"""bin/elasticsplunk.py, the ess command: its helpers, and whole runs under splunklib's newer protocol.

The runs start the command the way Splunk does: from a copy of the app in a made-up $SPLUNK_HOME, with a getinfo and
execute chunks on standard input. The cluster is a fake server on 127.0.0.1, whose answers follow the documented
responses. The getinfo metadata has the fields that splunklib reads; it hasn't been compared with a real Splunk's yet.
All names and values are made up.
"""

import csv
import http.server
import io
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse

BIN = pathlib.Path(__file__).resolve().parent.parent / "bin"
sys.path.insert(0, str(BIN))

import elasticsplunk as ess  # noqa: E402  (dispatch() runs only as __main__)

SESSION_KEY = "made-up-session-key-7f3a"
EARLIEST, LATEST = 1796119200.0, 1796122800.5
SHARDS_OK = {"total": 1, "successful": 1, "skipped": 0, "failed": 0}


class FlattenTest(unittest.TestCase):

    def test_objects_and_lists(self):
        doc = {
            "@timestamp": "2026-12-27T12:00:00Z", "message": "made-up", "count": 3, "ok": True, "off": False,
            "agent": {"name": "made-up-agent", "os": {"family": "made-up"}},
            "tags": ["a", "b"], "one": ["only"], "none": None, "empty": [], "nothing": {},
            "process": [{"pid": 1, "args": ["x"]}, {"pid": 2, "args": ["y", "z"]}],
        }
        self.assertEqual(ess.flatten(doc), {
            "@timestamp": "2026-12-27T12:00:00Z", "message": "made-up", "count": 3, "ok": "true", "off": "false",
            "agent.name": "made-up-agent", "agent.os.family": "made-up", "tags": ["a", "b"], "one": "only",
            "process.pid": [1, 2], "process.args": ["x", "y", "z"],
        })

    def test_dotted_keys_and_objects_meet(self):
        self.assertEqual(ess.flatten({"a.b": 1, "a": {"b": 2}}), {"a.b": [1, 2]})

    def test_source_value(self):
        doc = {"@timestamp": 1, "event": {"created": 2}, "log.level": 3}
        fields = ("@timestamp", "event.created", "log.level", "x", "event.x")
        self.assertEqual([ess.source_value(doc, f) for f in fields], [1, 2, 3, None, None])


class EpochTest(unittest.TestCase):

    def test_dates(self):
        cases = {
            "2026-12-27T12:00:00Z": 1798372800.0,
            "2026-12-27T12:00:00.250Z": 1798372800.25,
            "2026-12-27T13:00:00+01:00": 1798372800.0,
            "2026-12-27T13:00:00+0100": 1798372800.0,
            "2026-12-27T12:00:00": 1798372800.0,
            "2026-12-27T12:00:00.123456789Z": 1798372800.123456,
            "2026-12-27": 1798329600.0,
            " 2026-12-27T12:00:00Z ": 1798372800.0,
            1798372800250: 1798372800.25,
            1798372800250.0: 1798372800.25,
            "1798372800250": 1798372800.25,
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertAlmostEqual(ess.epoch(value), expected, places=5)

    def test_not_dates(self):
        for value in (None, True, "", "yesterday", "27.12.2026", [1798372800250], {"date": 1}):
            with self.subTest(value=value):
                self.assertIsNone(ess.epoch(value))


class SearchBodyTest(unittest.TestCase):

    def test_range_and_query(self):
        self.assertEqual(ess.search_body("level:error", "@timestamp", EARLIEST, LATEST), {"query": {"bool": {"filter": [
            {"range": {"@timestamp": {"gte": 1796119200000, "lt": 1796122800500, "format": "epoch_millis"}}},
            {"query_string": {"query": "level:error"}},
        ]}}})

    def test_open_ends(self):
        self.assertEqual(ess.search_body("*", "@timestamp", 0, LATEST)["query"]["bool"]["filter"][0],
                         {"range": {"@timestamp": {"lt": 1796122800500, "format": "epoch_millis"}}})
        self.assertEqual(ess.search_body("*", "@timestamp", 0, 0), {"query": {"bool": {"filter": [
            {"query_string": {"query": "*"}}]}}})
        self.assertEqual(ess.search_body("*", None, EARLIEST, LATEST), ess.search_body("*", "@timestamp", 0, 0))

    def test_source_filter(self):
        body = ess.search_body("*", None, includes=("a", "b.*"), excludes=["c"])
        self.assertEqual(body["_source"], {"includes": ["a", "b.*"], "excludes": ["c"]})


class MappingFieldsTest(unittest.TestCase):

    def test_fields(self):
        mappings = {
            "logs-a": {"mappings": {"properties": {
                "@timestamp": {"type": "date"},
                "message": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                "agent": {"properties": {"name": {"type": "keyword"}, "os": {"properties": {"family": {
                    "type": "keyword"}}}}},
                "process": {"type": "nested", "properties": {"pid": {"type": "long"}}},
            }}},
            "logs-b": {"mappings": {"properties": {"extra": {"type": "keyword"}, "message": {"type": "text"}}}},
            "logs-empty": {"mappings": {}},
        }
        self.assertEqual(ess.mapping_fields(mappings), [
            "@timestamp", "agent.name", "agent.os.family", "extra", "message", "process.pid"])


class SearchBnfTest(unittest.TestCase):
    """default/searchbnf.conf names the options that ess has, and no others."""

    def test_options(self):
        import configparser
        from splunklib.searchcommands import Option
        from splunklib.searchcommands.search_command import SearchCommand
        conf = configparser.ConfigParser(interpolation=None)
        conf.read(BIN.parent / "default" / "searchbnf.conf", encoding="utf-8")
        named = set(re.findall(r"(\w+)=", conf["ess-command"]["syntax"] + conf["ess-options"]["syntax"]))

        def options(cls):
            return {name for name, value in vars(cls).items() if isinstance(value, Option)}

        # splunklib's own options, such as record, aren't for searches.
        self.assertEqual(named, options(ess.ElasticSplunk) - options(SearchCommand))


def hit(n, source):
    return {"_index": "logs-made-up-1", "_id": f"id-{n}", "_score": None, "_source": source,
            "sort": [1796119200000 + n, n]}


def page(hits, pit_id="pit-1"):
    return {"pit_id": pit_id, "took": 1, "timed_out": False, "_shards": SHARDS_OK,
            "hits": {"max_score": None, "hits": hits}}


class FakeCluster(http.server.BaseHTTPRequestHandler):
    """Answers from the server's script: (method, path) -> a list of (status, body); records each request. A status
    of None closes the connection without an answer."""

    def answer(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length)) if length else None
        path = urllib.parse.urlsplit(self.path).path
        self.server.seen.append((self.command, self.path, body))
        answers = self.server.script.get((self.command, path))
        status, answer = answers.pop(0) if answers else (404, {"error": {"type": "made_up_exception",
                                                                         "reason": f"no answer for {path}"}})
        if status is None:
            self.close_connection = True
            return
        data = json.dumps(answer).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_DELETE = answer

    def log_message(self, *args):
        pass


def chunk(metadata, body=""):
    meta, data = json.dumps(metadata).encode(), body.encode()
    return f"chunked 1.0,{len(meta)},{len(data)}\n".encode() + meta + data


def read_chunks(output):
    stream, chunks = io.BytesIO(output), []
    while header := stream.readline():
        _, lengths = header.decode().split(" ", 1)
        _, meta_length, body_length = lengths.strip().split(",")
        metadata = json.loads(stream.read(int(meta_length)) or b"{}")
        chunks.append((metadata, stream.read(int(body_length)).decode()))
    return chunks


def records(body):
    """Rows from splunklib's CSV, multivalue fields as lists, empty fields left out."""
    rows = list(csv.reader(io.StringIO(body)))
    if not rows:
        return []
    header, result = rows[0], []
    for values in rows[1:]:
        row = dict(zip(header, values))
        record = {}
        for name in header:
            if name.startswith("__mv_") or row[name] == "":
                continue
            mv = row.get("__mv_" + name, "")
            record[name] = [v.replace("$$", "$") for v in mv[1:-1].split("$;$")] if mv else row[name]
        result.append(record)
    return result


class EssRunTest(unittest.TestCase):
    """ess as Splunk runs it, against a fake cluster without a login."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.home = pathlib.Path(cls.tmp.name) / "splunk"
        cls.app = cls.home / "etc" / "apps" / "elasticsplunk"
        shutil.copytree(BIN, cls.app / "bin", ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copytree(BIN.parent / "default", cls.app / "default")
        (cls.app / "local").mkdir()
        (cls.home / "var" / "log" / "splunk").mkdir(parents=True)
        cls.dispatch = pathlib.Path(cls.tmp.name) / "dispatch"
        cls.dispatch.mkdir()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeCluster)
        self.httpd.script, self.httpd.seen = {}, []
        thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        thread.start()

        def stop():
            self.httpd.shutdown()
            self.httpd.server_close()
            thread.join(5)

        self.addCleanup(stop)
        self.configure("elasticsearch")

    def configure(self, server, **settings):
        entry = {"server": server, "hosts": [f"http://127.0.0.1:{self.httpd.server_address[1]}"], **settings}
        (self.app / "local" / "elasticsplunk.json").write_text(json.dumps({"lab": entry}))

    def script(self, method, path, *answers):
        self.httpd.script[(method, path)] = list(answers)

    def run_ess(self, *args, earliest=EARLIEST, latest=LATEST, maxresultrows=50000, executes=1):
        searchinfo = {
            "args": list(args), "raw_args": list(args), "dispatch_dir": str(self.dispatch), "sid": "made-up-sid",
            "app": "search", "owner": "admin", "username": "admin", "session_key": SESSION_KEY,
            "splunkd_uri": "https://127.0.0.1:8089", "splunk_version": "10.9.0", "search": "| ess " + " ".join(args),
            "command": "ess", "maxresultrows": maxresultrows, "earliest_time": str(earliest),
            "latest_time": str(latest),
        }
        stdin = chunk({"action": "getinfo", "preview": False, "searchinfo": searchinfo})
        stdin += b"".join(chunk({"action": "execute", "finished": False}) for _ in range(executes))
        run = subprocess.run([sys.executable, "-B", "-s", "-E", str(self.app / "bin" / "elasticsplunk.py")],
                             input=stdin, capture_output=True, cwd=self.home, env={"SPLUNK_HOME": str(self.home)},
                             timeout=60)
        self.assertNotIn(SESSION_KEY.encode(), run.stdout + run.stderr)
        log = self.home / "var" / "log" / "splunk" / "elasticsplunk.log"
        if log.exists():
            self.assertNotIn(SESSION_KEY, log.read_text())
        chunks = read_chunks(run.stdout)
        messages = [m for meta, _ in chunks for m in (meta.get("inspector") or {}).get("messages", [])]
        events = [r for _, body in chunks[1:] for r in records(body)]
        return run.returncode, chunks, messages, events

    def requests(self, method=None):
        return [(m, p, b) for m, p, b in self.httpd.seen if method in (None, m)]

    def test_search(self):
        self.script("POST", "/logs-*/_pit", (200, {"id": "pit-1"}))
        self.script("POST", "/_search",
                    (200, page([hit(1, {"@timestamp": "2026-12-27T12:00:00.250Z", "message": "first",
                                        "agent": {"name": "a1"}, "tags": ["x", "y"]}),
                                hit(2, {"@timestamp": "2026-12-27T12:00:01Z", "message": "second", "self": "s",
                                        "rule": {"level": 5}})])),
                    (200, page([])))
        self.script("DELETE", "/_pit", (200, {"succeeded": True, "num_freed": 1}))
        code, chunks, messages, events = self.run_ess("eaddr=lab", "index=logs-*", 'query=message:"made up"',
                                                      "include_es=true", "include_raw=true")
        self.assertEqual((code, messages), (0, []))
        self.assertEqual(chunks[0][0].get("type"), "stateful")
        first, second = events
        self.assertEqual(float(first["_time"]), 1798372800.25)
        self.assertEqual((first["agent.name"], first["tags"], first["es_index"], first["es_id"]),
                         ("a1", ["x", "y"], "logs-made-up-1", "id-1"))
        self.assertEqual(json.loads(first["_raw"])["agent"], {"name": "a1"})
        # Fields that only the second event has are kept.
        self.assertEqual((second["rule.level"], second["self"], float(second["_time"])), ("5", "s", 1798372801.0))
        self.assertNotIn("rule.level", first)

        opened, searched, closed = self.requests("POST")[0], self.requests("POST")[1], self.requests("DELETE")[0]
        self.assertEqual(opened[1], "/logs-*/_pit?keep_alive=5m")
        self.assertEqual(searched[2]["query"], {"bool": {"filter": [
            {"range": {"@timestamp": {"gte": 1796119200000, "lt": 1796122800500, "format": "epoch_millis"}}},
            {"query_string": {"query": 'message:"made up"'}},
        ]}})
        self.assertEqual(searched[2]["sort"], [{"@timestamp": {"order": "desc", "unmapped_type": "date"}},
                                               {"_shard_doc": "desc"}])
        self.assertEqual(closed[2], {"id": "pit-1"})

    def test_chunks_limit_and_fields(self):
        self.configure("opensearch", tsfield="event.created")
        hits = [hit(n, {"event": {"created": f"2026-12-27T12:00:0{n}Z"}, f"only{n}": n}) for n in range(3)]
        self.script("POST", "/logs/_search/point_in_time", (200, {"pit_id": "pit-1"}))
        self.script("POST", "/_search", (200, page(hits[:2])), (200, page(hits[2:])))
        self.script("DELETE", "/_search/point_in_time", (200, {"pits": [{"pit_id": "pit-1", "successful": True}]}))
        code, chunks, messages, events = self.run_ess("eaddr=lab", "index=logs", "limit=3", "fields=only0,only1",
                                                      maxresultrows=2, executes=2)
        self.assertEqual((code, messages), (0, []))
        self.assertEqual([e.get("only0") or e.get("only1") or e.get("only2") for e in events], ["0", "1", "2"])
        self.assertEqual(len(chunks), 3)
        searches = [b for m, p, b in self.requests("POST") if p == "/_search"]
        self.assertEqual(searches[0]["_source"], {"includes": ["only0", "only1", "event.created"]})
        self.assertEqual([s["size"] for s in searches], [3, 1])
        self.assertEqual(self.requests("DELETE")[0][2], {"pit_id": ["pit-1"]})

    def test_all_time_and_no_timestamp(self):
        for args, sort in ((("eaddr=lab", "index=logs"), "@timestamp"), (("eaddr=lab", "index=logs",
                                                                            "no_timestamp=true"), None)):
            with self.subTest(args=args):
                self.httpd.seen.clear()
                self.script("POST", "/logs/_pit", (200, {"id": "pit-1"}))
                self.script("POST", "/_search", (200, page([hit(1, {"message": "m"})])), (200, page([])))
                self.script("DELETE", "/_pit", (200, {}))
                code, _, messages, events = self.run_ess(*args, earliest=0, latest=0)
                body = self.requests("POST")[1][2]
                self.assertEqual(body["query"], {"bool": {"filter": [{"query_string": {"query": "*"}}]}})
                if sort:
                    self.assertEqual(code, 0)
                    self.assertEqual(messages, [["WARN", "some events have no @timestamp that ess can read as a "
                                                         "time: their _time is empty"]])
                    self.assertNotIn("_time", events[0])
                else:
                    self.assertEqual((code, messages), (0, []))
                    self.assertEqual(body["sort"], [{"_shard_doc": "asc"}])
                    self.assertIn("_time", events[0])

    def test_get_mapping(self):
        self.script("GET", "/logs/_mapping", (200, {"logs": {"mappings": {"properties": {
            "@timestamp": {"type": "date"}, "agent": {"properties": {"name": {"type": "keyword"}}},
            "unused": {"type": "keyword"}}}}}))
        self.script("POST", "/logs/_pit", (200, {"id": "pit-1"}))
        self.script("POST", "/_search", (200, page([hit(1, {"@timestamp": "2026-12-27T12:00:00Z"})])),
                    (200, page([])))
        self.script("DELETE", "/_pit", (200, {}))
        code, chunks, _, _ = self.run_ess("eaddr=lab", "index=logs", "get_mapping=true")
        self.assertEqual(code, 0)
        header = next(csv.reader(io.StringIO(chunks[1][1])))
        self.assertTrue({"@timestamp", "agent.name", "unused", "_time"} <= set(header))

    def test_indices_list(self):
        self.script("GET", "/logs-*/_settings/index.creation_date,index.number_of_shards,index.number_of_replicas,"
                           "index.uuid", (200, {
                               "logs-b": {"settings": {"index.creation_date": "1796119200000",
                                                       "index.number_of_shards": "1",
                                                       "index.number_of_replicas": "0", "index.uuid": "made-up-b"}},
                               "logs-a": {"settings": {"index.creation_date": "1796032800000",
                                                       "index.number_of_shards": "2",
                                                       "index.number_of_replicas": "1", "index.uuid": "made-up-a"}}}))
        self.script("GET", "/logs-*/_alias", (200, {"logs-a": {"aliases": {"logs": {}, "all": {}}},
                                                    "logs-b": {"aliases": {}}}))
        code, _, messages, events = self.run_ess("eaddr=lab", "action=indices-list", "index=logs-*")
        self.assertEqual((code, messages), (0, []))
        self.assertEqual([(e["name"], e.get("aliases"), e["number_of_shards"], e["uuid"]) for e in events],
                         [("logs-a", ["all", "logs"], "2", "made-up-a"), ("logs-b", None, "1", "made-up-b")])
        self.assertIn("flat_settings=true", self.requests("GET")[0][1])

    def test_indices_list_refused_for_all_indices(self):
        # OpenSearch 3.10.1's answer for a user with permissions on only some indices; the user is made up
        settings = "/_settings/index.creation_date,index.number_of_shards,index.number_of_replicas,index.uuid"
        refused = (403, {"error": {
            "root_cause": [{"type": "security_exception", "reason": "no permissions for "
                            "[indices:monitor/settings/get] and User [name=made-up-reader, backend_roles=[], "
                            "requestedTenant=null]"}],
            "type": "security_exception", "reason": "no permissions for [indices:monitor/settings/get] and User "
            "[name=made-up-reader, backend_roles=[], requestedTenant=null]"}, "status": 403})
        hint = ('OpenSearch refuses a list of all indices when the user may see only some of them: give index=, as in '
                'index="logs-*". ')
        cases = [
            ("opensearch, no index", "opensearch", "/*", (), refused, True),
            ("opensearch, index given", "opensearch", "/logs-*", ("index=logs-*",), refused, False),
            ("elasticsearch, no index", "elasticsearch", "/*", (), refused, False),
            ("opensearch, no index, wrong password", "opensearch", "/*", (), (401, "Unauthorized"), False),
        ]
        for name, server, prefix, args, answer, hinted in cases:
            with self.subTest(name):
                self.configure(server)
                self.script("GET", prefix + settings, answer)
                code, _, messages, events = self.run_ess("eaddr=lab", "action=indices-list", *args)
                self.assertEqual((code, events, len(messages)), (1, [], 1))
                self.assertIn(f"HTTP {answer[0]}: ", messages[0][1])
                if hinted:
                    # Splunk shows only a message's first 256 characters: the hint comes first
                    self.assertGreater(len(messages[0][1]), 256)
                    self.assertTrue(messages[0][1][:256].startswith(hint + "http://127.0.0.1:"), messages[0][1])
                else:
                    self.assertNotIn("OpenSearch refuses", messages[0][1])

    def test_wrong_server_type(self):
        self.configure("opensearch")
        index = "logs-made-up-application-with-a-long-name-" + "x" * 80
        path = f"/{index}/_search/point_in_time"
        self.script("POST", path, (400, {"error": f"no handler found for uri [{path}?keep_alive=5m] and method "
                                                  "[POST]"}))
        code, _, messages, events = self.run_ess("eaddr=lab", f"index={index}")
        self.assertEqual((code, events, len(messages)), (1, [], 1))
        # Splunk shows only a message's first 256 characters: the hint comes first
        self.assertGreater(len(messages[0][1]), 256)
        self.assertTrue(messages[0][1][:256].startswith("Is server in elasticsplunk.json right for this cluster? It "
                                                        "says opensearch. http://127.0.0.1:"), messages[0][1])
        self.assertTrue(messages[0][1].endswith("and method [POST]"), messages[0][1])

    def test_cluster_health(self):
        self.script("GET", "/_cluster/health", (200, {"cluster_name": "made-up", "status": "green",
                                                      "timed_out": False, "number_of_nodes": 1}))
        code, _, messages, events = self.run_ess("eaddr=lab", "action=cluster-health")
        self.assertEqual((code, messages), (0, []))
        self.assertEqual({k: events[0][k] for k in ("cluster_name", "status", "timed_out")},
                         {"cluster_name": "made-up", "status": "green", "timed_out": "false"})

    def test_errors_end_the_search(self):
        reason = {"error": {"type": "parse_exception", "reason": "failed to parse [{made-up}]"}}
        cases = [
            (("eaddr=missing", "index=logs"), "no cluster missing in elasticsplunk.json"),
            (("eaddr=https://node1.example:9200", "index=logs"), "eaddr names a cluster"),
            (("eaddr=lab",), "action=search needs index"),
            (("eaddr=lab", "index=logs"), "HTTP 400: parse_exception: failed to parse [{made-up}]"),
        ]
        for args, fragment in cases:
            with self.subTest(args=args):
                self.script("POST", "/logs/_pit", (400, reason))
                code, _, messages, events = self.run_ess(*args)
                self.assertEqual(code, 1)
                self.assertEqual(events, [])
                self.assertEqual(len(messages), 1)
                self.assertEqual(messages[0][0], "ERROR")
                self.assertIn(fragment, messages[0][1])

    def test_options_refused(self):
        for arg in ("earliest=-1h", "latest=now", "use_ssl=true", "verify_certs=false", "scan=true", "stype=doc",
                    "limit=0", "include_es=maybe", "action=delete"):
            with self.subTest(arg=arg):
                code, _, messages, _ = self.run_ess("eaddr=lab", "index=logs", arg)
                self.assertEqual(code, 1)
                self.assertTrue(any(arg in text for _, text in messages), messages)
                self.assertEqual(self.httpd.seen, [])

    def test_words_without_a_name_refused(self):
        # What an unquoted list may leave: Splunk splits fields=message,host.name at the comma
        code, _, messages, _ = self.run_ess("eaddr=lab", "index=logs", "fields=message", "limit=2", "host.name")
        self.assertEqual(code, 1)
        self.assertEqual([tuple(m) for m in messages], [
            ("ERROR", 'words without a name in the arguments: host.name. A list needs quotes, as in fields="a,b": '
                      'Splunk splits an unquoted value at its commas')])
        self.assertEqual(self.httpd.seen, [])

    def test_eaddr_required(self):
        code, _, messages, _ = self.run_ess("index=logs")
        self.assertEqual(code, 1)
        self.assertIn('A value for "eaddr" is required', [text for _, text in messages])


if __name__ == "__main__":
    unittest.main()
