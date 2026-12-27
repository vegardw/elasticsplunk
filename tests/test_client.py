"""bin/elasticsplunk_client.py, with a fake connection pool and against local servers on 127.0.0.1.

The fake pool's answers follow the servers' documented responses; all names and values in them are made up. The
local servers check what urllib3 really does: failover, redirects, TLS with a CA file, and a login sent only after
the certificate checks pass.
"""

import base64
import http.server
import json
import pathlib
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
import warnings

BIN = pathlib.Path(__file__).resolve().parent.parent / "bin"
sys.path.insert(0, str(BIN))

import urllib3  # noqa: E402  (the bundled copy, from bin/)
from urllib3._collections import HTTPHeaderDict  # noqa: E402

import elasticsplunk_client as client  # noqa: E402

ES_INFO = {
    "name": "es-node-1", "cluster_name": "made-up-cluster", "cluster_uuid": "made-up-uuid",
    "version": {"number": "9.6.0", "build_flavor": "default", "build_type": "tar", "build_snapshot": False},
    "tagline": "You Know, for Search",
}
OS_INFO = {
    "name": "os-node-1", "cluster_name": "made-up-cluster", "cluster_uuid": "made-up-uuid",
    "version": {"distribution": "opensearch", "number": "3.10.1", "build_type": "tar", "build_snapshot": False},
    "tagline": "The OpenSearch Project: https://opensearch.org/",
}
ES_HEADERS = {"X-Elastic-Product": "Elasticsearch", "Content-Type": "application/json"}
NOT_FOUND = {
    "error": {
        "root_cause": [{"type": "index_not_found_exception", "reason": "no such index [missing]"}],
        "type": "index_not_found_exception", "reason": "no such index [missing]", "index": "missing",
    },
    "status": 404,
}
SHARDS_OK = {"total": 2, "successful": 2, "skipped": 0, "failed": 0}


def hit(n, timestamp):
    return {
        "_index": ".ds-logs-made-up-000001", "_id": f"id-{n}", "_score": None,
        "_source": {"@timestamp": timestamp, "message": f"made-up event {n}"},
        "sort": [1796119200000 + n, 4294967296 + n],
    }


def page(pit_id, hits, shards=SHARDS_OK, timed_out=False):
    return {
        "pit_id": pit_id, "took": 3, "timed_out": timed_out, "_shards": shards,
        "hits": {"max_score": None, "hits": hits},
    }


def ok(body, headers=None):
    return (200, body, headers or {"Content-Type": "application/json"})


class FakeResponse:
    def __init__(self, status, data, headers):
        self.status = status
        self.data = data
        self.headers = HTTPHeaderDict(headers)


class FakePool:
    """Answers requests from a script: (status, body, headers) tuples, or exceptions to raise."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls = []

    def request(self, method, url, body=None, headers=None, **kwargs):
        self.calls.append({
            "method": method, "url": url, "body": json.loads(body) if body else None,
            "headers": dict(headers or {}), "kwargs": kwargs,
        })
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        status, body, headers = answer
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        return FakeResponse(status, data, headers)

    def urls(self):
        return [(call["method"], call["url"]) for call in self.calls]


def make_client(*answers, hosts=("https://node1:9200",), server=client.ELASTICSEARCH, **settings):
    pool = FakePool(*answers)
    return client.Client(list(hosts), server, pool=pool, **settings), pool


class SettingsTest(unittest.TestCase):

    def test_uses_the_bundled_urllib3(self):
        self.assertTrue(pathlib.Path(urllib3.__file__).is_relative_to(BIN))

    def test_refused_hosts(self):
        for hosts in ([], ["node1:9200"], ["ftp://node1"], ["https://made-up-user:secret@node1:9200"],
                      ["https://node1:9200/?x=1"], ["https://"]):
            with self.subTest(hosts=hosts), self.assertRaises(client.ConfigError):
                client.Client(hosts, client.ELASTICSEARCH, pool=FakePool())

    def test_server_types(self):
        for server in (client.ELASTICSEARCH, client.OPENSEARCH):
            with self.subTest(server=server):
                self.assertEqual(client.Client(["https://node1:9200"], server, pool=FakePool()).server, server)
        for server in ("Elasticsearch", "solr", None):
            with self.subTest(server=server), self.assertRaises(client.ConfigError):
                client.Client(["https://node1:9200"], server, pool=FakePool())

    def test_base_urls(self):
        c, pool = make_client(ok({}), ok({}), hosts=["https://Node1:9200/", "https://proxy.made-up/elastic/"])
        c.request("GET", "/")
        c._current = 1
        c.request("GET", "/_cluster/health")
        self.assertEqual(pool.urls(), [("GET", "https://node1:9200/"),
                                       ("GET", "https://proxy.made-up/elastic/_cluster/health")])

    def test_login_only_over_https(self):
        for login in ({"username": "reader", "password": "made-up"}, {"api_key": "bWFkZS11cDprZXk="}):
            with self.subTest(login=login), self.assertRaises(client.ConfigError):
                client.Client(["https://node1:9200", "http://node2:9200"], client.ELASTICSEARCH, pool=FakePool(),
                              **login)

    def test_conflicting_logins(self):
        for login in ({"username": "reader", "password": "made-up", "api_key": "x"}, {"password": "made-up"}):
            with self.subTest(login=login), self.assertRaises(client.ConfigError):
                client.Client(["https://node1:9200"], client.ELASTICSEARCH, pool=FakePool(), **login)

    def test_basic_login(self):
        c, pool = make_client(ok({}), username="reader", password="made-up pässword")
        c.request("GET", "/")
        expected = "Basic " + base64.b64encode("reader:made-up pässword".encode("utf-8")).decode()
        self.assertEqual(pool.calls[0]["headers"]["Authorization"], expected)

    def test_api_key(self):
        c, pool = make_client(ok({}), api_key="bWFkZS11cDprZXk=")
        c.request("GET", "/")
        self.assertEqual(pool.calls[0]["headers"]["Authorization"], "ApiKey bWFkZS11cDprZXk=")

    def test_api_key_a_header_can_carry(self):
        for key in ("made-up\nkey", "made-up key", "made-up-kéy", "made-up-key\r"):
            with self.subTest(key=key), self.assertRaises(client.ConfigError) as caught:
                client.Client(["https://node1:9200"], client.ELASTICSEARCH, pool=FakePool(), api_key=key)
            self.assertIn("an HTTP header can't carry", str(caught.exception))
            self.assertNotIn("made-up", str(caught.exception))

    def test_no_login(self):
        c, pool = make_client(ok({}))
        c.request("GET", "/")
        self.assertNotIn("Authorization", pool.calls[0]["headers"])

    def test_repr_hides_the_login(self):
        c, _ = make_client(username="reader", password="made-up-secret")
        self.assertNotIn("made-up-secret", repr(c))

    def test_no_redirects_or_retries(self):
        c, pool = make_client(ok({}))
        c.request("GET", "/")
        self.assertEqual(pool.calls[0]["kwargs"], {"redirect": False, "retries": False})


class RequestTest(unittest.TestCase):
    HOSTS = ("https://node1:9200", "https://node2:9200")

    def test_failover_on_connection_error(self):
        c, pool = make_client(urllib3.exceptions.ConnectTimeoutError("made-up timeout"), ok({"acknowledged": True}),
                              ok({}), hosts=self.HOSTS)
        self.assertEqual(c.request("GET", "/").host, "https://node2:9200")
        c.request("GET", "/")  # starts with the host that answered
        self.assertEqual([url for _, url in pool.urls()],
                         ["https://node1:9200/", "https://node2:9200/", "https://node2:9200/"])

    def test_failover_on_503(self):
        c, pool = make_client((503, b"", {}), ok({}), hosts=self.HOSTS)
        self.assertEqual(c.request("GET", "/").host, "https://node2:9200")

    def test_503_from_the_last_host(self):
        c, _ = make_client((503, b"", {}), (503, b"", {}), hosts=self.HOSTS)
        with self.assertRaises(client.ServerError) as caught:
            c.request("GET", "/")
        self.assertEqual(caught.exception.status, 503)

    def test_no_host_answers(self):
        c, _ = make_client(urllib3.exceptions.ProtocolError("made-up reset"), OSError("made-up refused"),
                           hosts=self.HOSTS)
        with self.assertRaises(client.ConnectionFailed) as caught:
            c.request("GET", "/")
        self.assertIn("node1:9200: made-up reset", str(caught.exception))
        self.assertIn("node2:9200: made-up refused", str(caught.exception))

    def test_error_answer_without_failover(self):
        c, pool = make_client((404, NOT_FOUND, {}), hosts=self.HOSTS)
        with self.assertRaises(client.ServerError) as caught:
            c.request("POST", "/missing/_search")
        error = caught.exception
        self.assertEqual((error.status, error.error_type), (404, "index_not_found_exception"))
        self.assertIn("no such index [missing]", str(error))
        self.assertEqual(len(pool.calls), 1)

    def test_plain_text_error(self):
        c, _ = make_client((401, b"Unauthorized", {"Content-Type": "text/plain"}))
        with self.assertRaisesRegex(client.ServerError, "HTTP 401: Unauthorized"):
            c.request("GET", "/")

    def test_redirect_is_an_error(self):
        c, pool = make_client((302, b"", {"Location": "https://elsewhere.made-up/"}), hosts=self.HOSTS)
        with self.assertRaisesRegex(client.ServerError, "HTTP 302"):
            c.request("GET", "/")
        self.assertEqual(len(pool.calls), 1)

    def test_answer_not_json(self):
        for data in (b"<html>made-up proxy page</html>", b"[1, 2]", b""):
            with self.subTest(data=data):
                c, _ = make_client((200, data, {}))
                with self.assertRaisesRegex(client.ServerError, "not a JSON object"):
                    c.request("GET", "/")

    def test_params_and_body(self):
        c, pool = make_client(ok({}))
        c.request("POST", "/logs/_pit", body={"a": 1}, params={"keep_alive": "1m"})
        self.assertEqual(pool.calls[0]["url"], "https://node1:9200/logs/_pit?keep_alive=1m")
        self.assertEqual(pool.calls[0]["body"], {"a": 1})

    def test_path_starts_with_a_slash(self):
        c, _ = make_client()
        with self.assertRaises(ValueError):
            c.request("GET", "_search")


class SearchTest(unittest.TestCase):

    def test_elasticsearch_paging(self):
        hits = [hit(1, "2026-12-01T10:00:00.000Z"), hit(2, "2026-12-01T10:00:01.000Z")]
        c, pool = make_client(
            ok({"id": "pit-a", "_shards": SHARDS_OK}),
            ok(page("pit-b", hits)), ok(page("pit-c", [])), ok({"succeeded": True, "num_freed": 1}),
        )
        query = {"query": {"match_all": {}}, "_source": ["message"]}
        result = list(c.search("logs-*,other-*", query, sort_field="@timestamp", page_size=2))
        self.assertEqual(result, hits)
        self.assertEqual(pool.urls(), [
            ("POST", "https://node1:9200/logs-*,other-*/_pit?keep_alive=1m"),
            ("POST", "https://node1:9200/_search"),
            ("POST", "https://node1:9200/_search"),
            ("DELETE", "https://node1:9200/_pit"),
        ])
        first, second = pool.calls[1]["body"], pool.calls[2]["body"]
        self.assertEqual(first, {
            "query": {"match_all": {}}, "_source": ["message"],
            "pit": {"id": "pit-a", "keep_alive": "1m"},
            "sort": [{"@timestamp": {"order": "asc", "unmapped_type": "date"}}, {"_shard_doc": "asc"}],
            "size": 2, "track_total_hits": False,
        })
        self.assertEqual(second["pit"]["id"], "pit-b")
        self.assertEqual(second["search_after"], hits[1]["sort"])
        self.assertEqual(pool.calls[3]["body"], {"id": "pit-c"})
        self.assertEqual(query, {"query": {"match_all": {}}, "_source": ["message"]})

    def test_opensearch_paging(self):
        hits = [hit(1, "2026-12-01T10:00:00.000Z")]
        c, pool = make_client(
            ok({"pit_id": "pit-a", "_shards": SHARDS_OK, "creation_time": 1796119200000}),
            ok(page("pit-a", hits)), ok(page("pit-a", [])), ok({"pits": [{"pit_id": "pit-a", "successful": True}]}),
            server=client.OPENSEARCH,
        )
        self.assertEqual(list(c.search("wazuh-events-*", sort_field="@timestamp", order="desc")), hits)
        self.assertEqual(pool.urls()[0], ("POST", "https://node1:9200/wazuh-events-*/_search/point_in_time"
                                                  "?keep_alive=1m"))
        self.assertEqual(pool.calls[1]["body"]["sort"],
                         [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}, {"_shard_doc": "desc"}])
        self.assertEqual(pool.urls()[3], ("DELETE", "https://node1:9200/_search/point_in_time"))
        self.assertEqual(pool.calls[3]["body"], {"pit_id": ["pit-a"]})

    def test_without_a_sort_field(self):
        c, pool = make_client(ok({"pit_id": "p"}), ok(page("p", [])), ok({}), server=client.OPENSEARCH)
        list(c.search("logs"))
        self.assertEqual(pool.calls[1]["body"]["sort"], [{"_shard_doc": "asc"}])

    def test_index_names_are_quoted(self):
        c, pool = make_client(ok({"pit_id": "p"}), ok(page("p", [])), ok({}), server=client.OPENSEARCH)
        list(c.search("logs/_doc?x=#"))
        self.assertEqual(pool.urls()[0][1],
                         "https://node1:9200/logs%2F_doc%3Fx%3D%23/_search/point_in_time?keep_alive=1m")
        for index in ("", ".", ".."):
            with self.subTest(index=index), self.assertRaises(client.ConfigError):
                c2, pool2 = make_client(server=client.OPENSEARCH)
                list(c2.search(index))
            self.assertEqual(pool2.calls, [])

    def test_limit(self):
        c, pool = make_client(
            ok({"id": "p"}),
            ok(page("p", [hit(1, "t1"), hit(2, "t2")])), ok(page("p", [hit(3, "t3")])), ok({}),
        )
        self.assertEqual(len(list(c.search("logs", page_size=2, limit=3))), 3)
        self.assertEqual([call["body"].get("size") for call in pool.calls[1:3]], [2, 1])
        self.assertEqual(pool.urls()[-1], ("DELETE", "https://node1:9200/_pit"))
        self.assertEqual(pool.answers, [])

    def test_closed_when_the_caller_stops(self):
        c, pool = make_client(ok({"id": "p"}),
                              ok(page("p", [hit(1, "t1"), hit(2, "t2")])), ok({}))
        hits = c.search("logs", page_size=2)
        next(hits)
        hits.close()
        self.assertEqual(pool.urls()[-1], ("DELETE", "https://node1:9200/_pit"))

    def test_closed_on_errors(self):
        c, pool = make_client(ok({"id": "p"}), (500, {"error": "made-up"}, {}), ok({}))
        with self.assertRaisesRegex(client.ServerError, "HTTP 500"):
            list(c.search("logs"))
        self.assertEqual(pool.urls()[-1], ("DELETE", "https://node1:9200/_pit"))

    def test_failed_close_keeps_the_first_error(self):
        c, _ = make_client(ok({"id": "p"}), (500, {"error": "made-up"}, {}),
                           OSError("made-up refused"))
        with self.assertRaisesRegex(client.ServerError, "HTTP 500"):
            list(c.search("logs"))

    def test_shard_failures(self):
        shards = {"total": 2, "successful": 1, "skipped": 0, "failed": 1, "failures": [
            {"shard": 0, "index": "logs", "reason": {"type": "query_shard_exception", "reason": "made-up reason"}}]}
        c, pool = make_client(ok({"id": "p"}), ok(page("p", [hit(1, "t")], shards)), ok({}))
        with self.assertRaisesRegex(client.ServerError, "1 shards failed: query_shard_exception: made-up reason"):
            list(c.search("logs"))
        self.assertEqual(pool.urls()[-1], ("DELETE", "https://node1:9200/_pit"))

    def test_timed_out(self):
        c, _ = make_client(ok({"id": "p"}), ok(page("p", [], timed_out=True)), ok({}))
        with self.assertRaisesRegex(client.ServerError, "timed out"):
            list(c.search("logs"))

    def test_wrong_server_type(self):
        # The servers' answers for the other's point-in-time paths, as Elasticsearch 9.6.0 and OpenSearch 3.10.1 gave
        # them; the index is made up
        cases = [
            (client.ELASTICSEARCH, "/logs/_pit?keep_alive=1m", "POST"),
            (client.OPENSEARCH, "/logs/_search/point_in_time?keep_alive=1m", "POST"),
        ]
        for server, path, method in cases:
            with self.subTest(server=server):
                answer = {"error": f"no handler found for uri [{path}] and method [{method}]"}
                c, pool = make_client((400, answer, {}), server=server)
                with self.assertRaises(client.ServerError) as caught:
                    list(c.search("logs"))
                self.assertEqual(str(caught.exception),
                                 f"Is server in elasticsplunk.json right for this cluster? It says {server}. "
                                 f"https://node1:9200: HTTP 400: no handler found for uri [{path}] and method "
                                 f"[{method}]")
                self.assertEqual(caught.exception.status, 400)
                self.assertEqual(len(pool.calls), 1)

    def test_wrong_server_type_on_close(self):
        answer = {"error": "no handler found for uri [/_search/point_in_time] and method [DELETE]"}
        c, _ = make_client((400, answer, {}), server=client.OPENSEARCH)
        with self.assertRaisesRegex(client.ServerError, r"^Is server in elasticsplunk.json right for this cluster\? "
                                                        r"It says opensearch\. https://node1:9200: HTTP 400: no "
                                                        r"handler found for uri \[/_search/point_in_time\]"):
            c.close_pit("p")

    def test_other_errors_get_no_server_hint(self):
        # OpenSearch 3.10.1 takes DELETE /_pit for deleting an index named _pit
        invalid = {"error": {"root_cause": [{"type": "invalid_index_name_exception", "reason": "Invalid index name "
                                             "[_pit], must not start with '_'."}],
                             "type": "invalid_index_name_exception",
                             "reason": "Invalid index name [_pit], must not start with '_'."}, "status": 400}
        no_handler = {"error": "no handler found for uri [/logs/_search] and method [POST]"}
        cases = [
            ("open, 400 parse_exception", client.ELASTICSEARCH,
             (400, {"error": {"type": "parse_exception", "reason": "made-up"}}, {}), lambda c: c.open_pit("logs")),
            ("open, 404", client.ELASTICSEARCH, (404, NOT_FOUND, {}), lambda c: c.open_pit("missing")),
            ("close, 400 invalid index name", client.ELASTICSEARCH, (400, invalid, {}), lambda c: c.close_pit("p")),
            ("a search without a point in time", client.OPENSEARCH, (400, no_handler, {}),
             lambda c: c.search_page("logs")),
        ]
        for name, server, answer, call in cases:
            with self.subTest(name), self.assertRaises(client.ServerError) as caught:
                c, _ = make_client(answer, server=server)
                call(c)
            self.assertNotIn("Is server", str(caught.exception))

    def test_arguments_checked_before_any_request(self):
        c, pool = make_client()
        for settings in ({"order": "newest"}, {"page_size": 0}, {"limit": -1}):
            with self.subTest(settings=settings), self.assertRaises(ValueError):
                c.search("logs", **settings)
        self.assertEqual(pool.calls, [])


class MetadataTest(unittest.TestCase):
    """The calls beyond searching: their paths, with index names quoted as for a search."""

    def test_paths(self):
        c, pool = make_client(ok({"logs": {"mappings": {}}}), ok({}), ok({}), ok({"status": "green"}))
        self.assertEqual(c.mapping("logs"), {"logs": {"mappings": {}}})
        c.index_settings("logs-*,other", ["index.uuid", "index.creation_date"])
        c.aliases("lögs")
        self.assertEqual(c.cluster_health(), {"status": "green"})
        self.assertEqual(pool.urls(), [
            ("GET", "https://node1:9200/logs/_mapping"),
            ("GET", "https://node1:9200/logs-*,other/_settings/index.uuid,index.creation_date?flat_settings=true"),
            ("GET", "https://node1:9200/l%C3%B6gs/_alias"),
            ("GET", "https://node1:9200/_cluster/health"),
        ])

    def test_index_names_checked(self):
        c, pool = make_client()
        for call in (c.mapping, c.aliases, lambda index: c.index_settings(index, ["index.uuid"])):
            for index in ("", ".", ".."):
                with self.subTest(index=index), self.assertRaises(client.ConfigError):
                    call(index)
        self.assertEqual(pool.calls, [])


class UpdateTest(unittest.TestCase):
    """A partial update of one document. The answers follow the update API's documented response."""

    UPDATED = {"_index": "tickets-1", "_id": "id-1", "_version": 2, "result": "updated", "_seq_no": 5,
               "_primary_term": 1, "_shards": {"total": 2, "successful": 1, "failed": 0}}

    def test_request(self):
        for server in (client.ELASTICSEARCH, client.OPENSEARCH):
            with self.subTest(server=server):
                c, pool = make_client(ok(self.UPDATED), server=server)
                doc = {"state": "closed", "host": {"owner": "alice"}, "tags": ["a", "b"]}
                self.assertEqual(c.update("tickets-1", "id-1", doc), self.UPDATED)
                self.assertEqual(pool.urls(), [("POST", "https://node1:9200/tickets-1/_update/id-1")])
                self.assertEqual(pool.calls[0]["body"], {"doc": doc})

    def test_index_and_id_quoted(self):
        c, pool = make_client(ok(self.UPDATED))
        c.update(".ds-tickets-2026.12.27-000001", "a/b?c=#d e", {"x": "1"})
        self.assertEqual(pool.urls()[0][1],
                         "https://node1:9200/.ds-tickets-2026.12.27-000001/_update/a%2Fb%3Fc%3D%23d%20e")

    def test_one_index_and_an_id(self):
        c, pool = make_client()
        for index in ("tickets-*", "tickets-1,tickets-2", "remote:tickets-1", "", ".", "..", None):
            with self.subTest(index=index), self.assertRaises(client.ConfigError):
                c.update(index, "id-1", {"x": "1"})
        for doc_id in ("", None, 1):
            with self.subTest(doc_id=doc_id), self.assertRaises(client.ConfigError):
                c.update("tickets-1", doc_id, {"x": "1"})
        self.assertEqual(pool.calls, [])

    def test_missing_document(self):
        missing = {"error": {"root_cause": [{"type": "document_missing_exception", "reason": "[id-9]: document missing",
                                             "index": "tickets-1", "shard": "0"}],
                             "type": "document_missing_exception", "reason": "[id-9]: document missing",
                             "index": "tickets-1", "shard": "0"}, "status": 404}
        c, _ = make_client((404, missing, {}))
        with self.assertRaises(client.ServerError) as caught:
            c.update("tickets-1", "id-9", {"x": "1"})
        self.assertEqual((caught.exception.status, caught.exception.error_type), (404, "document_missing_exception"))
        self.assertIn("[id-9]: document missing", str(caught.exception))


class SearchPageTest(unittest.TestCase):
    """search_page: one search, without a point in time, on the index's own path."""

    def test_request(self):
        hits = [hit(1, "2026-12-01T10:00:00Z")]
        c, pool = make_client(ok(page(None, hits)))
        body = {"query": {"match_all": {}}}
        self.assertEqual(c.search_page("lögs-*", body, sort_field="@timestamp", order="desc", size=25), hits)
        self.assertEqual(pool.urls(), [("POST", "https://node1:9200/l%C3%B6gs-*/_search")])
        self.assertEqual(pool.calls[0]["body"], {
            "query": {"match_all": {}}, "size": 25, "track_total_hits": False,
            "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}]})
        self.assertEqual(body, {"query": {"match_all": {}}})  # the caller's body isn't changed

    def test_without_a_sort_field(self):
        c, pool = make_client(ok(page(None, [])))
        self.assertEqual(c.search_page("logs"), [])
        self.assertEqual(pool.calls[0]["body"], {"size": 10, "track_total_hits": False})

    def test_partial_results(self):
        shards = {"total": 2, "successful": 1, "skipped": 0, "failed": 1, "failures": [
            {"shard": 0, "index": "logs", "reason": {"type": "query_shard_exception", "reason": "made-up reason"}}]}
        c, _ = make_client(ok(page(None, [hit(1, "t")], shards)))
        with self.assertRaisesRegex(client.ServerError, "1 shards failed"):
            c.search_page("logs")
        c, _ = make_client(ok(page(None, [], timed_out=True)))
        with self.assertRaisesRegex(client.ServerError, "timed out"):
            c.search_page("logs")

    def test_arguments_checked_before_any_request(self):
        c, pool = make_client()
        for call in (lambda: c.search_page("logs", order="newest"), lambda: c.search_page("logs", size=-1),
                     lambda: c.search_page("..")):
            with self.assertRaises((ValueError, client.ConfigError)):
                call()
        self.assertEqual(pool.calls, [])


class Handler(http.server.BaseHTTPRequestHandler):
    """Answers from the server's script: path -> (status, body, headers); records each request."""

    def do_GET(self):
        self.server.seen.append((self.path, self.headers.get("Authorization")))
        status, body, headers = self.server.script.get(self.path, (404, {"error": "made-up"}, {}))
        data = json.dumps(body).encode()
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


class LocalServer:
    def __init__(self, script, tls_context=None):
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.script = script
        self.httpd.seen = []
        if tls_context:
            self.httpd.socket = tls_context.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    @property
    def seen(self):
        return self.httpd.seen

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(5)


def closed_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class LocalHttpTest(unittest.TestCase):

    def setUp(self):
        self.server = LocalServer({"/": ok(OS_INFO), "/moved": (302, {}, {"Location": "/"})})
        self.addCleanup(self.server.stop)

    def test_failover_from_a_closed_port(self):
        c = client.Client([f"http://127.0.0.1:{closed_port()}", f"http://127.0.0.1:{self.server.port}"],
                          client.OPENSEARCH, connect_timeout=2, timeout=5)
        self.assertEqual(c.request("GET", "/").body, OS_INFO)

    def test_redirect_not_followed(self):
        c = client.Client([f"http://127.0.0.1:{self.server.port}"], client.OPENSEARCH, timeout=5)
        with self.assertRaisesRegex(client.ServerError, "HTTP 302"):
            c.request("GET", "/moved")
        self.assertEqual([path for path, _ in self.server.seen], ["/moved"])


def openssl(*args, cwd):
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True, timeout=60)


@unittest.skipUnless(shutil.which("openssl"), "needs the openssl command to make a test CA")
class LocalTlsTest(unittest.TestCase):
    """A made-up CA and a server certificate for the name localhost only, not for 127.0.0.1."""

    @classmethod
    def setUpClass(cls):
        cls.dir = pathlib.Path(tempfile.mkdtemp())
        cls.addClassCleanup(shutil.rmtree, cls.dir)
        (cls.dir / "server.ext").write_text(
            "subjectAltName = DNS:localhost\nbasicConstraints = CA:FALSE\n"
            "keyUsage = critical, digitalSignature, keyEncipherment\nextendedKeyUsage = serverAuth\n"
            "authorityKeyIdentifier = keyid\n")
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2",
                "-subj", "/CN=Made-up test CA", "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign", cwd=cls.dir)
        openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "server.key", "-out", "server.csr",
                "-subj", "/CN=localhost", cwd=cls.dir)
        openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
                "-out", "server.pem", "-days", "2", "-extfile", "server.ext", cwd=cls.dir)
        cls.ca = str(cls.dir / "ca.pem")

    def setUp(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.dir / "server.pem", self.dir / "server.key")
        self.server = LocalServer({"/": ok(ES_INFO, ES_HEADERS)}, context)
        self.addCleanup(self.server.stop)
        self.login = {"username": "reader", "password": "made-up"}

    def test_trusted_with_the_ca_file(self):
        c = client.Client([f"https://localhost:{self.server.port}"], client.ELASTICSEARCH, ca_file=self.ca,
                          timeout=5, **self.login)
        self.assertEqual(c.request("GET", "/").body, ES_INFO)
        expected = "Basic " + base64.b64encode(b"reader:made-up").decode()
        self.assertEqual(self.server.seen, [("/", expected)])

    def test_unknown_ca_refused_before_the_login(self):
        c = client.Client([f"https://localhost:{self.server.port}"], client.ELASTICSEARCH, timeout=5, **self.login)
        with self.assertRaisesRegex(client.ConnectionFailed, "CERTIFICATE_VERIFY_FAILED"):
            c.request("GET", "/")
        self.assertEqual(self.server.seen, [])

    def test_wrong_name_refused_before_the_login(self):
        c = client.Client([f"https://127.0.0.1:{self.server.port}"], client.ELASTICSEARCH, ca_file=self.ca,
                          timeout=5, **self.login)
        with self.assertRaisesRegex(client.ConnectionFailed, "mismatch"):
            c.request("GET", "/")
        self.assertEqual(self.server.seen, [])

    def test_checks_off(self):
        c = client.Client([f"https://127.0.0.1:{self.server.port}"], client.ELASTICSEARCH, verify_certs=False,
                          timeout=5)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            self.assertEqual(c.request("GET", "/").body, ES_INFO)
        self.assertTrue(any(issubclass(w.category, urllib3.exceptions.InsecureRequestWarning) for w in caught))


if __name__ == "__main__":
    unittest.main()
