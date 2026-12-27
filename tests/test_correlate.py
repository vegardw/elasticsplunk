"""bin/elasticsplunk_correlate.py, the esscorrelate command: its helpers, and whole runs under splunklib's newer
protocol, with records in the execute chunks, against the fake cluster of test_ess. All names and values are made up;
the addresses are from the documentation ranges (RFC 5737).
"""

import collections
import configparser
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

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ess import BIN, EARLIEST, LATEST, SESSION_KEY, SHARDS_OK, FakeCluster, chunk, read_chunks, records  # noqa: E402,E501

import elasticsplunk_correlate as correlate  # noqa: E402  (dispatch() runs only as __main__)
from elasticsplunk_client import ConfigError  # noqa: E402

INDEX = "logs-made-up"


def match(field, value):
    return {"match": {field: {"query": value, "lenient": True}}}


class CorrelationFieldsTest(unittest.TestCase):

    def test_names_and_mappings(self):
        self.assertEqual(correlate.correlation_fields(["src_ip=source.ip", "user", " host = host.name "]),
                         [("src_ip", "source.ip"), ("user", "user"), ("host", "host.name")])

    def test_refused(self):
        for names in ([], None, ["=x"], ["a="], ["a=b=c"], [""]):
            with self.subTest(names=names), self.assertRaises(ConfigError):
                correlate.correlation_fields(names)


class ClausesTest(unittest.TestCase):
    pairs = [("src_ip", "source.ip"), ("user", "user.name")]

    def test_all_fields(self):
        clauses, key = correlate.correlation_clauses(self.pairs, {"src_ip": "192.0.2.1", "user": "alice"}, False)
        self.assertEqual(clauses, [match("source.ip", "192.0.2.1"), match("user.name", "alice")])
        self.assertEqual(key, (("source.ip", ("192.0.2.1",)), ("user.name", ("alice",))))

    def test_a_missing_field_means_no_search(self):
        for record in ({"src_ip": "192.0.2.1"}, {"src_ip": "192.0.2.1", "user": ""}, {}):
            with self.subTest(record=record):
                self.assertEqual(correlate.correlation_clauses(self.pairs, record, False), (None, None))

    def test_any_field(self):
        clauses, _ = correlate.correlation_clauses(self.pairs, {"src_ip": "192.0.2.1", "user": "alice"}, True)
        self.assertEqual(clauses, [{"bool": {"should": [match("source.ip", "192.0.2.1"),
                                                        match("user.name", "alice")],
                                             "minimum_should_match": 1}}])
        clauses, key = correlate.correlation_clauses(self.pairs, {"user": "alice"}, True)
        self.assertEqual(clauses, [match("user.name", "alice")])
        self.assertEqual(key, (("user.name", ("alice",)),))
        self.assertEqual(correlate.correlation_clauses(self.pairs, {"host": "x"}, True), (None, None))

    def test_multivalue(self):
        clauses, key = correlate.correlation_clauses([("src_ip", "source.ip")],
                                                     {"src_ip": ["192.0.2.1", "", "198.51.100.7"]}, False)
        self.assertEqual(clauses, [{"bool": {"should": [match("source.ip", "192.0.2.1"),
                                                        match("source.ip", "198.51.100.7")],
                                             "minimum_should_match": 1}}])
        self.assertEqual(key, (("source.ip", ("192.0.2.1", "198.51.100.7")),))


class MergeTest(unittest.TestCase):

    def test_values_in_order(self):
        self.assertEqual(correlate.merge([{"es.a": "1", "es.b": ["x", "y"]}, {"es.a": "2"}, {"es.c": True}]),
                         {"es.a": ["1", "2"], "es.b": ["x", "y"], "es.c": True})
        self.assertEqual(correlate.merge([]), {})


class RememberTest(unittest.TestCase):
    """The cache of hits: bounded by sets of values and by hits in all, the oldest dropped first."""

    def test_sets(self):
        cache = collections.OrderedDict()
        for n in range(4):
            correlate.remember(cache, f"k{n}", [{"n": n}], max_sets=3, max_hits=100)
        self.assertEqual(list(cache), ["k1", "k2", "k3"])

    def test_hits(self):
        cache = collections.OrderedDict()
        correlate.remember(cache, "a", [{}] * 4, max_sets=10, max_hits=10)
        correlate.remember(cache, "b", [{}] * 5, max_sets=10, max_hits=10)
        self.assertEqual(list(cache), ["a", "b"])
        correlate.remember(cache, "c", [{}] * 3, max_sets=10, max_hits=10)
        self.assertEqual(list(cache), ["b", "c"])
        # The newest stays even when it alone has more than max_hits.
        correlate.remember(cache, "d", [{}] * 12, max_sets=10, max_hits=10)
        self.assertEqual(list(cache), ["d"])

    def test_defaults(self):
        self.assertGreater(correlate.CACHE_HITS, correlate.MAX_HITS)


class SearchBnfTest(unittest.TestCase):
    """default/searchbnf.conf names the options that esscorrelate has, and no others."""

    def test_options(self):
        from splunklib.searchcommands import Option
        from splunklib.searchcommands.search_command import SearchCommand
        conf = configparser.ConfigParser(interpolation=None)
        conf.read(BIN.parent / "default" / "searchbnf.conf", encoding="utf-8")
        named = set(re.findall(r"(\w+)=", conf["esscorrelate-command"]["syntax"]
                               + conf["esscorrelate-options"]["syntax"]))

        def options(cls):
            return {name for name, value in vars(cls).items() if isinstance(value, Option)}

        self.assertEqual(named, options(correlate.ElasticSplunkCorrelate) - options(SearchCommand))


def answer(*hits):
    return 200, {"took": 1, "timed_out": False, "_shards": SHARDS_OK, "hits": {"max_score": None, "hits": list(hits)}}


def doc(n, source):
    return {"_index": INDEX, "_id": f"id-{n}", "_score": None, "_source": source}


def csv_body(rows):
    """Records as Splunk sends them: CSV, a multivalue field with its __mv_ column."""
    names = []
    for row in rows:
        names.extend(name for name in row if name not in names)
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow([column for name in names for column in (name, "__mv_" + name)])
    for row in rows:
        values = []
        for name in names:
            value = row.get(name, "")
            if isinstance(value, list):
                values += ["\n".join(value), ";".join("$" + v.replace("$", "$$") + "$" for v in value)]
            else:
                values += [value, ""]
        writer.writerow(values)
    return out.getvalue()


class CorrelateRunTest(unittest.TestCase):
    """esscorrelate as Splunk runs it, against a fake cluster without a login."""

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
        entry = {"server": "opensearch", "hosts": [f"http://127.0.0.1:{self.httpd.server_address[1]}"]}
        (self.app / "local" / "elasticsplunk.json").write_text(json.dumps({"lab": entry}))

    def script(self, *answers):
        self.httpd.script[("POST", f"/{INDEX}/_search")] = list(answers)

    def run_correlate(self, args, *chunks_of_records):
        args = ["eaddr=lab", f"index={INDEX}", *args]
        searchinfo = {
            "args": args, "raw_args": args, "dispatch_dir": str(self.dispatch), "sid": "made-up-sid",
            "app": "search", "owner": "admin", "username": "admin", "session_key": SESSION_KEY,
            "splunkd_uri": "https://127.0.0.1:8089", "splunk_version": "10.9.0",
            "search": "| esscorrelate " + " ".join(args), "command": "esscorrelate", "maxresultrows": 50000,
            "earliest_time": str(EARLIEST), "latest_time": str(LATEST),
        }
        stdin = chunk({"action": "getinfo", "preview": False, "searchinfo": searchinfo})
        for n, rows in enumerate(chunks_of_records):
            stdin += chunk({"action": "execute", "finished": n == len(chunks_of_records) - 1}, csv_body(rows))
        run = subprocess.run([sys.executable, "-B", "-s", "-E", str(self.app / "bin" / "elasticsplunk_correlate.py")],
                             input=stdin, capture_output=True, cwd=self.home, env={"SPLUNK_HOME": str(self.home)},
                             timeout=60)
        self.assertNotIn(SESSION_KEY.encode(), run.stdout + run.stderr)
        chunks = read_chunks(run.stdout)
        messages = [m for meta, _ in chunks for m in (meta.get("inspector") or {}).get("messages", [])]
        out = [r for _, body in chunks[1:] for r in records(body)]
        return run.returncode, chunks, messages, out

    def searches(self):
        return [body for method, _, body in self.httpd.seen if method == "POST"]

    def test_a_row_per_hit_and_the_record_unchanged(self):
        self.script(answer(doc(1, {"@timestamp": "2026-12-01T10:00:02Z", "source": {"ip": "192.0.2.1"},
                                   "user": {"name": "alice"}, "only_first": "x"}),
                           doc(2, {"@timestamp": "2026-12-01T10:00:01Z", "source": {"ip": "192.0.2.1"},
                                   "user": {"name": "bob"}})),
                    answer())
        code, chunks, messages, out = self.run_correlate(
            ["correlate_fields=src_ip=source.ip"],
            [{"_time": "1796119300", "src_ip": "192.0.2.1", "host": "web-01.example", "user": "carol"},
             {"_time": "1796119400", "src_ip": "198.51.100.7", "host": "web-02.example"}])
        self.assertEqual((code, messages), (0, []))
        self.assertEqual(chunks[0][0]["type"], "stateful")
        record = {"_time": "1796119300", "src_ip": "192.0.2.1", "host": "web-01.example", "user": "carol"}
        self.assertEqual(out, [
            {**record, "es.@timestamp": "2026-12-01T10:00:02Z", "es.source.ip": "192.0.2.1", "es.user.name": "alice",
             "es.only_first": "x", "es._time": "1796119202.0"},
            {**record, "es.@timestamp": "2026-12-01T10:00:01Z", "es.source.ip": "192.0.2.1", "es.user.name": "bob",
             "es._time": "1796119201.0"},
            {"_time": "1796119400", "src_ip": "198.51.100.7", "host": "web-02.example"},
        ])
        first = self.searches()[0]
        self.assertEqual(first["query"]["bool"]["filter"], [
            {"range": {"@timestamp": {"gte": round(EARLIEST * 1000), "lt": round(LATEST * 1000),
                                      "format": "epoch_millis"}}},
            {"query_string": {"query": "*"}},
            match("source.ip", "192.0.2.1")])
        self.assertEqual(first["sort"], [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}])
        self.assertEqual((first["size"], first["track_total_hits"]), (10000, False))
        self.assertNotIn("pit", first)

    def test_same_values_searched_once_across_chunks(self):
        self.script(answer(doc(1, {"source": {"ip": "192.0.2.1"}})), answer())
        code, _, _, out = self.run_correlate(
            ["correlate_fields=src_ip=source.ip", "no_timestamp=true"],
            [{"src_ip": "192.0.2.1", "n": "1"}, {"src_ip": "198.51.100.7", "n": "2"}],
            [{"src_ip": "192.0.2.1", "n": "3"}])
        self.assertEqual(code, 0)
        self.assertEqual(len(self.searches()), 2)
        self.assertEqual([(r["n"], r.get("es.source.ip")) for r in out],
                         [("1", "192.0.2.1"), ("2", None), ("3", "192.0.2.1")])
        self.assertNotIn("sort", self.searches()[0])
        self.assertEqual(len(self.searches()[0]["query"]["bool"]["filter"]), 2)  # no range

    def test_return_mv(self):
        self.script(answer(doc(1, {"user": "alice", "tags": ["a", "b"]}), doc(2, {"user": "bob"})))
        code, _, _, out = self.run_correlate(["correlate_fields=user", "return_mv=true", "include_es=true",
                                              "convert_timestamp=false"], [{"user": "alice", "n": "1"}])
        self.assertEqual(code, 0)
        self.assertEqual(out, [{"user": "alice", "n": "1", "es.user": ["alice", "bob"], "es.tags": ["a", "b"],
                                "es._index": [INDEX, INDEX], "es._id": ["id-1", "id-2"]}])

    def test_records_not_searched(self):
        code, _, _, out = self.run_correlate(["correlate_fields=src_ip,user"],
                                             [{"src_ip": "192.0.2.1", "n": "1"}, {"user": "", "n": "2"}])
        self.assertEqual(code, 0)
        self.assertEqual(self.searches(), [])
        self.assertEqual(out, [{"src_ip": "192.0.2.1", "n": "1"}, {"n": "2"}])

    def test_match_any_and_multivalue(self):
        self.script(answer())
        code, _, _, out = self.run_correlate(
            ["correlate_fields=src_ip=source.ip,dest_ip=destination.ip", "match_any=true", "query=event.kind:alert",
             "fields=source.ip,user", "include_raw=true"],
            [{"src_ip": ["192.0.2.1", "192.0.2.2"], "n": "1"}])
        self.assertEqual(code, 0)
        body = self.searches()[0]
        self.assertEqual(body["query"]["bool"]["filter"][1:], [
            {"query_string": {"query": "event.kind:alert"}},
            {"bool": {"should": [match("source.ip", "192.0.2.1"), match("source.ip", "192.0.2.2")],
                      "minimum_should_match": 1}}])
        self.assertEqual(body["_source"], {"includes": ["source.ip", "user", "@timestamp"]})
        self.assertEqual(out, [{"src_ip": ["192.0.2.1", "192.0.2.2"], "n": "1"}])

    def test_errors_end_the_search(self):
        self.script((403, {"error": {"type": "security_exception", "reason": "made-up refusal"}, "status": 403}))
        code, _, messages, _ = self.run_correlate(["correlate_fields=user"], [{"user": "alice"}])
        self.assertEqual(code, 1)
        self.assertEqual(len(messages), 1)
        self.assertEqual(messages[0][0], "ERROR")
        self.assertIn("HTTP 403: security_exception: made-up refusal", messages[0][1])
        # default/logging.conf: the whole message in the app's log too, under the command's own logger.
        log = (self.home / "var" / "log" / "splunk" / "elasticsplunk.log").read_text()
        self.assertRegex(log, r"Level=ERROR, Pid=\d+, Logger=ElasticSplunkCorrelate, File=elasticsplunk_correlate\.py, "
                              r"Line=\d+, .*HTTP 403: security_exception: made-up refusal")
        code, _, messages, _ = self.run_correlate(["correlate_fields=a=b=c"], [{"a": "1"}])
        self.assertEqual(code, 1)
        self.assertIn("correlate_fields: 'a=b=c' is a field name, or record_field=index_field", messages[0][1])

    def test_options_refused(self):
        for args, text in ((["correlate_fields=user", "limit=10001"], "Illegal value: limit=10001"),
                           (["correlate_fields=user", "earliest=-1h"], "Unrecognized option: earliest=-1h"),
                           (["correlate_fields=user", "fields=a", "b", "c"],
                            "words without a name in the arguments: b c. A list needs quotes"),
                           ([], "correlate_fields")):
            with self.subTest(args=args):
                code, _, messages, _ = self.run_correlate(args, [{"user": "alice"}])
                self.assertNotEqual(code, 0)
                self.assertTrue(any(text in m[1] for m in messages), messages)
        self.assertEqual(self.searches(), [])


if __name__ == "__main__":
    unittest.main()
