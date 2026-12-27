"""bin/elasticsplunk_update.py, the essupdate command: its helpers, and whole runs under splunklib's newer protocol,
with records in the execute chunks, against the fake cluster of test_ess. The answers follow the update API's
documented response; all names and values are made up.
"""

import configparser
import http.server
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
from test_correlate import csv_body  # noqa: E402
from test_ess import BIN, EARLIEST, LATEST, SESSION_KEY, FakeCluster, chunk, read_chunks, records  # noqa: E402

import elasticsplunk_update as update  # noqa: E402  (dispatch() runs only as __main__)
from elasticsplunk_client import ClientError, ConfigError  # noqa: E402

INDEX = "tickets-made-up-1"


def updated(doc_id, version=2, result="updated", index=INDEX):
    return 200, {"_index": index, "_id": doc_id, "_version": version, "result": result, "_seq_no": version,
                 "_primary_term": 1, "_shards": {"total": 2, "successful": 1, "failed": 0}}


MISSING = (404, {"error": {
    "root_cause": [{"type": "document_missing_exception", "reason": "[id-2]: document missing", "index": INDEX}],
    "type": "document_missing_exception", "reason": "[id-2]: document missing", "index": INDEX}, "status": 404})


class UpdateFieldsTest(unittest.TestCase):

    def test_names(self):
        self.assertEqual(update.update_fields([" state", "host.owner "], "es_index", "es_id"), ["state", "host.owner"])

    def test_refused(self):
        cases = [
            ([], "fields names the record's fields"),
            (None, "fields names the record's fields"),
            (["state", ""], "fields names the record's fields"),
            (["_time"], "starting with _"),
            (["_raw"], "starting with _"),
            (["host..owner"], "an empty part"),
            ([".owner"], "an empty part"),
            (["es_index"], "names the document or the result"),
            (["es_id"], "names the document or the result"),
            (["es_result"], "names the document or the result"),
            (["state", "state"], "names a field twice"),
            (["host", "host.owner"], "would both write 'host'"),
        ]
        for names, fragment in cases:
            with self.subTest(names=names), self.assertRaises(ConfigError) as caught:
                update.update_fields(names, "es_index", "es_id")
            self.assertIn(fragment, str(caught.exception))

    def test_other_document_fields(self):
        self.assertEqual(update.update_fields(["es_index"], "doc_index", "doc_id"), ["es_index"])
        with self.assertRaises(ConfigError):
            update.update_fields(["doc_id"], "doc_index", "doc_id")


class PartialDocumentTest(unittest.TestCase):

    def test_fields(self):
        record = {"state": "closed", "host.owner": "alice", "host.site": "made-up", "tags": ["a", "", "b"],
                  "empty": "", "none": [""], "other": "not written"}
        names = ["state", "host.owner", "host.site", "tags", "empty", "none", "missing"]
        self.assertEqual(update.partial_document(record, names),
                         {"state": "closed", "host": {"owner": "alice", "site": "made-up"}, "tags": ["a", "b"]})

    def test_nothing_to_write(self):
        self.assertEqual(update.partial_document({"state": "", "other": "x"}, ["state", "owner"]), {})


class SingleValueTest(unittest.TestCase):

    def test_values(self):
        record = {"a": "id-1", "b": ["id-2"], "c": ["", "id-3"], "d": "", "e": []}
        self.assertEqual([update.single_value(record, f) for f in "abcdef"], ["id-1", "id-2", "id-3", None, None, None])

    def test_several(self):
        with self.assertRaisesRegex(ClientError, "several values in es_id"):
            update.single_value({"es_id": ["id-1", "id-2"]}, "es_id")


class SearchBnfTest(unittest.TestCase):
    """default/searchbnf.conf names the options that essupdate has, and no others."""

    def test_options(self):
        from splunklib.searchcommands import Option
        from splunklib.searchcommands.search_command import SearchCommand
        conf = configparser.ConfigParser(interpolation=None)
        conf.read(BIN.parent / "default" / "searchbnf.conf", encoding="utf-8")
        named = set(re.findall(r"(\w+)=", conf["essupdate-command"]["syntax"] + conf["essupdate-options"]["syntax"]))

        def options(cls):
            return {name for name, value in vars(cls).items() if isinstance(value, Option)}

        self.assertEqual(named, options(update.ElasticSplunkUpdate) - options(SearchCommand))


class UpdateRunTest(unittest.TestCase):
    """essupdate as Splunk runs it, against a fake cluster without a login."""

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
        host = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        (self.app / "local" / "elasticsplunk.json").write_text(json.dumps({
            "lab-writer": {"server": "opensearch", "hosts": [host], "allow_update": True},
            "lab": {"server": "opensearch", "hosts": [host]},
        }))

    def script(self, doc_id, *answers, index=INDEX):
        self.httpd.script[("POST", f"/{index}/_update/{doc_id}")] = list(answers)

    def run_update(self, args, *chunks_of_records):
        args = list(args)
        searchinfo = {
            "args": args, "raw_args": args, "dispatch_dir": str(self.dispatch), "sid": "made-up-sid",
            "app": "search", "owner": "admin", "username": "admin", "session_key": SESSION_KEY,
            "splunkd_uri": "https://127.0.0.1:8089", "splunk_version": "10.9.0",
            "search": "| essupdate " + " ".join(args), "command": "essupdate", "maxresultrows": 50000,
            "earliest_time": str(EARLIEST), "latest_time": str(LATEST),
        }
        stdin = chunk({"action": "getinfo", "preview": False, "searchinfo": searchinfo})
        for n, rows in enumerate(chunks_of_records):
            stdin += chunk({"action": "execute", "finished": n == len(chunks_of_records) - 1}, csv_body(rows))
        run = subprocess.run([sys.executable, "-B", "-s", "-E", str(self.app / "bin" / "elasticsplunk_update.py")],
                             input=stdin, capture_output=True, cwd=self.home, env={"SPLUNK_HOME": str(self.home)},
                             timeout=60)
        self.assertNotIn(SESSION_KEY.encode(), run.stdout + run.stderr)
        chunks = read_chunks(run.stdout)
        messages = [m for meta, _ in chunks for m in (meta.get("inspector") or {}).get("messages", [])]
        out = [r for _, body in chunks[1:] for r in records(body)]
        return run.returncode, chunks, messages, out

    def updates(self):
        return [(path, body) for method, path, body in self.httpd.seen if method == "POST"]

    def test_records_pass_on_with_the_result(self):
        self.script("id-1", updated("id-1", 3))
        self.script("id-2", updated("id-2", 7, "noop"))
        rows = [
            {"_time": "1796119200", "es_index": INDEX, "es_id": "id-1", "state": "closed", "host.owner": "alice",
             "message": "made-up event"},
            {"_time": "1796119201", "es_index": INDEX, "es_id": "id-2", "state": "open", "host.owner": ["bob", "carol"],
             "message": "made-up event"},
        ]
        code, _, messages, out = self.run_update(["eaddr=lab-writer", "fields=state,host.owner"], rows)
        self.assertEqual((code, messages), (0, []))
        self.assertEqual(self.updates(), [
            (f"/{INDEX}/_update/id-1", {"doc": {"state": "closed", "host": {"owner": "alice"}}}),
            (f"/{INDEX}/_update/id-2", {"doc": {"state": "open", "host": {"owner": ["bob", "carol"]}}}),
        ])
        self.assertEqual(out, [{**rows[0], "es_result": "updated", "es_version": "3"},
                               {**rows[1], "es_result": "noop", "es_version": "7"}])

    def test_index_option_and_other_id_field(self):
        self.script("doc-9", updated("doc-9", index="tickets-made-up-2"), index="tickets-made-up-2")
        rows = [{"es_index": INDEX, "ticket": "doc-9", "state": "closed"}]
        code, _, messages, out = self.run_update(
            ["eaddr=lab-writer", "fields=state", "index=tickets-made-up-2", "id_field=ticket"], rows)
        self.assertEqual((code, messages), (0, []))
        self.assertEqual(self.updates(), [("/tickets-made-up-2/_update/doc-9", {"doc": {"state": "closed"}})])
        self.assertEqual(out[0]["es_result"], "updated")

    def test_records_with_nothing_to_write_pass_unchanged(self):
        self.script("id-1", updated("id-1"))
        rows = [{"es_index": INDEX, "es_id": "id-1", "state": "closed"}, {"es_index": INDEX, "es_id": "id-2"},
                {"state": "", "other": "x"}]
        code, _, messages, out = self.run_update(["eaddr=lab-writer", "fields=state"], rows)
        self.assertEqual((code, messages), (0, []))
        self.assertEqual(len(self.updates()), 1)
        self.assertEqual(out[1:], [{"es_index": INDEX, "es_id": "id-2"}, {"other": "x"}])

    def test_cluster_must_allow_updates(self):
        code, _, messages, out = self.run_update(["eaddr=lab", "fields=state"],
                                                 [{"es_index": INDEX, "es_id": "id-1", "state": "closed"}])
        self.assertEqual((code, out), (1, []))
        self.assertEqual([tuple(m) for m in messages], [
            ("ERROR", "cluster lab doesn't allow updates: its entry in elasticsplunk.json needs "
                      '"allow_update": true')])
        self.assertEqual(self.httpd.seen, [])
        # default/logging.conf: the message in the app's log too, under the command's own logger.
        log = (self.home / "var" / "log" / "splunk" / "elasticsplunk.log").read_text()
        self.assertRegex(log, r"Level=ERROR, Pid=\d+, Logger=ElasticSplunkUpdate, File=elasticsplunk_update\.py, "
                              r"Line=\d+, cluster lab doesn't allow updates")

    def test_max_updates_across_chunks(self):
        for n in (1, 2):
            self.script(f"id-{n}", updated(f"id-{n}"))
        chunks = [[{"es_index": INDEX, "es_id": f"id-{n}", "state": "closed"} for n in (1, 2)],
                  [{"es_index": INDEX, "es_id": f"id-{n}", "state": "closed"} for n in (3, 4)]]
        code, _, messages, out = self.run_update(["eaddr=lab-writer", "fields=state", "max_updates=2"], *chunks)
        self.assertEqual(code, 1)
        self.assertEqual([p for p, _ in self.updates()], [f"/{INDEX}/_update/id-1", f"/{INDEX}/_update/id-2"])
        self.assertEqual([r["es_id"] for r in out], ["id-1", "id-2"])
        self.assertEqual(len(messages), 1)
        self.assertTrue(messages[0][1].startswith("max_updates=2 reached: no more updates in this search, 2 done"),
                        messages)

    def test_a_failed_update_ends_the_search(self):
        self.script("id-1", updated("id-1"))
        self.script("id-2", MISSING)
        rows = [{"es_index": INDEX, "es_id": f"id-{n}", "state": "closed"} for n in (1, 2, 3)]
        code, _, messages, _ = self.run_update(["eaddr=lab-writer", "fields=state"], rows)
        self.assertEqual(code, 1)
        self.assertEqual(len(self.updates()), 2)
        self.assertEqual(len(messages), 1)
        self.assertTrue(messages[0][1].startswith("1 records updated before this error. http://127.0.0.1:"), messages)
        self.assertIn("HTTP 404: document_missing_exception: [id-2]: document missing", messages[0][1])

    def test_no_answer_ends_the_search_with_the_count(self):
        self.script("id-1", updated("id-1"))
        self.script("id-2", (None, None))  # the connection closes without an answer
        rows = [{"es_index": INDEX, "es_id": f"id-{n}", "state": "closed"} for n in (1, 2, 3)]
        code, _, messages, _ = self.run_update(["eaddr=lab-writer", "fields=state"], rows)
        self.assertEqual(code, 1)
        self.assertEqual(len(self.updates()), 2)
        self.assertEqual(len(messages), 1)
        self.assertTrue(messages[0][1].startswith("1 records updated before this error. no host answered: "
                                                  "http://127.0.0.1:"), messages)

    def test_records_without_a_document(self):
        cases = [
            ({"es_id": "id-1", "state": "closed"}, "a record has no index in es_index, and index isn't given"),
            ({"es_index": INDEX, "state": "closed"}, "a record has no document ID in es_id"),
            ({"es_index": INDEX, "es_id": ["id-1", "id-2"], "state": "closed"}, "a record has several values in es_id"),
            ({"es_index": "tickets-*", "es_id": "id-1", "state": "closed"}, "an update goes to one index"),
        ]
        for row, fragment in cases:
            with self.subTest(row=row):
                code, _, messages, _ = self.run_update(["eaddr=lab-writer", "fields=state"], [row])
                self.assertEqual(code, 1)
                self.assertIn(fragment, messages[0][1])
        self.assertEqual(self.httpd.seen, [])

    def test_options_refused(self):
        cases = [
            (["eaddr=lab-writer"], 'A value for "fields" is required'),
            (["fields=state"], 'A value for "eaddr" is required'),
            (["eaddr=lab-writer", "fields=_time"], "starting with _"),
            (["eaddr=lab-writer", "fields=state", "max_updates=0"], "Illegal value: max_updates=0"),
            (["eaddr=lab-writer", "fields=state", "stype=doc"], "Unrecognized option: stype=doc"),
            (["eaddr=lab-writer", "fields=state", "use_ssl=true"], "Unrecognized option: use_ssl=true"),
            (["eaddr=lab-writer", "fields=state", "owner"], "words without a name in the arguments: owner"),
        ]
        for args, text in cases:
            with self.subTest(args=args):
                code, _, messages, _ = self.run_update(args, [{"es_index": INDEX, "es_id": "id-1", "state": "x"}])
                self.assertNotEqual(code, 0)
                self.assertTrue(any(text in m[1] for m in messages), messages)
        self.assertEqual(self.httpd.seen, [])


if __name__ == "__main__":
    unittest.main()
