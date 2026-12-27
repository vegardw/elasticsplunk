"""bin/elasticsplunk_config.py: cluster settings, and secrets read from a fake splunkd on 127.0.0.1.

The fake splunkd answers in the Atom format that splunklib parses, with the keys that Splunk's REST API reference
lists for storage/passwords. It hasn't been compared with a real Splunk's answers yet. All names and values are made
up.
"""

import http.server
import json
import pathlib
import socket
import sys
import tempfile
import threading
import types
import unittest
import unittest.mock
import urllib.parse
from xml.sax.saxutils import escape

BIN = pathlib.Path(__file__).resolve().parent.parent / "bin"
sys.path.insert(0, str(BIN))

import elasticsplunk_client as client  # noqa: E402
import elasticsplunk_config as config  # noqa: E402

SECRET = "made-up-Secret-1"
SESSION_KEY = "made-up-session-key"
SECRET_PATH = "/servicesNS/nobody/elasticsplunk/storage/passwords/elasticsplunk%3Alab%3A"


def closed_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def entry(**changes):
    base = {"server": "elasticsearch", "hosts": ["https://node1.example:9200", "https://node2.example:9200"]}
    base.update(changes)
    return {key: value for key, value in base.items() if value is not None}


class ConfigFiles(unittest.TestCase):

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = pathlib.Path(tmp.name)
        self.ca = self.dir / "made-up-ca.pem"
        self.ca.write_text("made-up\n")

    def write(self, content):
        path = self.dir / "elasticsplunk.json"
        path.write_text(content if isinstance(content, str) else json.dumps(content))
        return str(path)

    def assertRefused(self, content, fragment, *, leaked=SECRET):
        with self.assertRaises(client.ConfigError) as caught:
            config.load(self.write(content))
        self.assertIn(fragment, str(caught.exception))
        self.assertNotIn(leaked, str(caught.exception))
        return caught.exception


class LoadTest(ConfigFiles):

    def test_settings(self):
        clusters = config.load(self.write({
            "lab-es": entry(ca_file=str(self.ca), login="password", username="reader", tsfield="event.created"),
            "lab.wazuh_1": entry(server="opensearch", hosts=["http://node3.example:9200"], verify_certs=False),
        }))
        self.assertEqual(clusters["lab-es"], config.Cluster(
            "lab-es", "elasticsearch", ("https://node1.example:9200", "https://node2.example:9200"), str(self.ca),
            True, "password", "reader", "event.created"))
        self.assertEqual(clusters["lab.wazuh_1"], config.Cluster(
            "lab.wazuh_1", "opensearch", ("http://node3.example:9200",), None, False, None, None, "@timestamp"))

    def test_api_key(self):
        self.assertEqual(config.load(self.write({"lab": entry(login="api_key")}))["lab"].login, "api_key")

    def test_allow_update(self):
        clusters = config.load(self.write({"lab": entry(), "lab-writer": entry(allow_update=True)}))
        self.assertEqual((clusters["lab"].allow_update, clusters["lab-writer"].allow_update), (False, True))

    def test_no_clusters(self):
        self.assertEqual(config.load(self.write({})), {})

    def test_missing_file(self):
        with self.assertRaisesRegex(client.ConfigError, "^no .*/missing.json: the clusters are set up there"):
            config.load(str(self.dir / "missing.json"))

    def test_not_json(self):
        self.assertRefused('{"lab": {"password": "' + SECRET + '",', "not valid JSON")

    def test_not_utf8(self):
        path = self.dir / "elasticsplunk.json"
        path.write_bytes(b'{"lab": "\xff"}')
        with self.assertRaisesRegex(client.ConfigError, "not UTF-8"):
            config.load(str(path))

    def test_not_objects(self):
        self.assertRefused([], "not a JSON object of clusters")
        self.assertRefused({"lab": ["https://node1.example:9200"]}, "cluster lab: not a JSON object")

    def test_names(self):
        for name in ("", "-lab", "lab:1", "lab/1", "lab 1", "läb", "a" * 65, "lab\n"):
            with self.subTest(name=name):
                self.assertRefused({name: entry()}, "a name is 1 to 64 letters")

    def test_secrets_refused(self):
        for key in sorted(config.SECRET_SETTINGS):
            with self.subTest(key=key):
                self.assertRefused({"lab": entry(**{key: SECRET})}, "goes into Splunk's secret storage")

    def test_unknown_setting(self):
        self.assertRefused({"lab": entry(use_ssl=True)}, "unknown setting 'use_ssl'")

    def test_values_refused(self):
        cases = [
            ({"server": None}, "'server'"),
            ({"server": "Elasticsearch"}, "'server'"),
            ({"server": "solr"}, "'server'"),
            ({"hosts": None}, "'hosts'"),
            ({"hosts": []}, "'hosts'"),
            ({"hosts": "https://node1.example:9200"}, "'hosts'"),
            ({"hosts": [9200]}, "'hosts'"),
            ({"hosts": ["ftp://node1.example"]}, "each of 'hosts'"),
            ({"hosts": ["node1.example:9200"]}, "each of 'hosts'"),
            ({"hosts": [f"https://reader:{SECRET}@node1.example:9200"]}, "each of 'hosts'"),
            ({"hosts": ["https://node1.example:9200/?key=" + SECRET]}, "each of 'hosts'"),
            ({"ca_file": "made-up-ca.pem"}, "'ca_file' is an absolute path"),
            ({"ca_file": 1}, "'ca_file' is an absolute path"),
            ({"ca_file": "/made-up/missing-ca.pem"}, "'ca_file' isn't a file"),
            ({"verify_certs": "false"}, "'verify_certs'"),
            ({"verify_certs": 0}, "'verify_certs'"),
            ({"login": "basic"}, "'login' is password or api_key"),
            ({"login": "password"}, "needs a 'username'"),
            ({"login": "password", "username": ""}, "needs a 'username'"),
            ({"username": "reader"}, "'username' goes with 'login' password"),
            ({"login": "api_key", "username": "reader"}, "'username' goes with 'login' password"),
            ({"login": "api_key", "server": "opensearch"}, "OpenSearch's API tokens aren't supported"),
            ({"login": "api_key", "hosts": ["https://node1.example:9200", "http://node2.example:9200"]},
             "a login goes only over https"),
            ({"login": "password", "username": "reader", "hosts": ["HTTP://node1.example:9200"]},
             "a login goes only over https"),
            ({"tsfield": ""}, "'tsfield'"),
            ({"tsfield": ["@timestamp"]}, "'tsfield'"),
            ({"allow_update": "true"}, "'allow_update' is true or false"),
            ({"allow_update": 1}, "'allow_update' is true or false"),
        ]
        for changes, fragment in cases:
            with self.subTest(changes=changes):
                error = self.assertRefused({"lab": entry(**changes)}, fragment)
                self.assertIn("cluster lab:", str(error))

    def test_values_not_shown(self):
        self.assertRefused({"lab": entry(ca_file=f"/made-up/{SECRET}.pem")}, "'ca_file' isn't a file")
        self.assertRefused({"lab": entry(server=SECRET)}, "'server'")

    def test_example(self):
        """default/elasticsplunk.json, the example in README.md, loads (its CA files are taken to exist)."""
        with unittest.mock.patch("os.path.isfile", return_value=True):
            clusters = config.load(str(BIN.parent / "default" / "elasticsplunk.json"))
        self.assertEqual({c.server for c in clusters.values()}, {"elasticsearch", "opensearch"})
        self.assertEqual({c.login for c in clusters.values()}, {"password", "api_key"})


class ClusterTest(ConfigFiles):

    def test_found(self):
        path = self.write({"lab": entry(), "other": entry(server="opensearch")})
        self.assertEqual(config.cluster("other", path).server, "opensearch")

    def test_unknown(self):
        with self.assertRaisesRegex(client.ConfigError, "^no cluster missing in elasticsplunk.json$"):
            config.cluster("missing", self.write({"lab": entry()}))

    def test_eaddr_checked_before_reading(self):
        for eaddr in ("https://node1.example:9200", "node1:9200,node2:9200", "", None):
            with self.subTest(eaddr=eaddr), self.assertRaisesRegex(client.ConfigError, "^eaddr names a cluster"):
                config.cluster(eaddr, str(self.dir / "missing.json"))

    def test_default_path(self):
        self.assertEqual(pathlib.Path(config.CONFIG_FILE), BIN.parent / "local" / "elasticsplunk.json")


class SplunkServiceTest(unittest.TestCase):

    def test_bound_to_the_app(self):
        service = config.splunk_service(types.SimpleNamespace(splunkd_uri="https://127.0.0.1:8089",
                                                              session_key=SESSION_KEY))
        self.assertEqual((service.scheme, service.host, service.port), ("https", "127.0.0.1", 8089))
        self.assertEqual((service.namespace.owner, service.namespace.app), ("nobody", "elasticsplunk"))
        self.assertEqual(service.token, SESSION_KEY)

    def test_refused(self):
        for uri, key in [(None, SESSION_KEY), ("", SESSION_KEY), (" ", SESSION_KEY), ("127.0.0.1:8089", SESSION_KEY),
                         ("ftp://127.0.0.1:8089", SESSION_KEY), ("https://127.0.0.1", SESSION_KEY),
                         ("https://127.0.0.1:port", SESSION_KEY), ("https://:8089", SESSION_KEY),
                         ("https://127.0.0.1:8089", None), ("https://127.0.0.1:8089", "")]:
            with self.subTest(uri=uri, key=key), self.assertRaises(client.ConfigError) as caught:
                config.splunk_service(types.SimpleNamespace(splunkd_uri=uri, session_key=key))
            self.assertNotIn(SESSION_KEY, str(caught.exception))
        with self.assertRaises(client.ConfigError):
            config.splunk_service(None)


def feed(*entries):
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom" xmlns:s="http://dev.splunk.com/ns/rest"
      xmlns:opensearch="http://a9.com/-/spec/opensearch/1.1/">
  <title>passwords</title>
  <id>https://127.0.0.1:8089/servicesNS/nobody/elasticsplunk/storage/passwords</id>
  <updated>2026-12-27T13:00:00+01:00</updated>
  <generator build="made-up" version="10.9.0"/>
  <author><name>Splunk</name></author>
  <opensearch:totalResults>{len(entries)}</opensearch:totalResults>
  <opensearch:itemsPerPage>30</opensearch:itemsPerPage>
  <opensearch:startIndex>0</opensearch:startIndex>
  <s:messages/>
  {"".join(entries)}
</feed>
""".encode()


def credential(clear_password, name="lab", app="elasticsplunk"):
    path = f"/servicesNS/nobody/{app}/storage/passwords/" + urllib.parse.quote(f"elasticsplunk:{name}:", safe="")
    return f"""<entry>
    <title>elasticsplunk:{name}:</title>
    <id>https://127.0.0.1:8089{path}</id>
    <updated>2026-12-27T13:00:00+01:00</updated>
    <link href="{path}" rel="alternate"/>
    <author><name>nobody</name></author>
    <link href="{path}" rel="list"/>
    <link href="{path}" rel="edit"/>
    <link href="{path}" rel="remove"/>
    <content type="text/xml">
      <s:dict>
        <s:key name="clear_password">{escape(clear_password)}</s:key>
        <s:key name="eai:acl">
          <s:dict>
            <s:key name="app">{app}</s:key>
            <s:key name="can_write">1</s:key>
            <s:key name="owner">nobody</s:key>
            <s:key name="sharing">app</s:key>
          </s:dict>
        </s:key>
        <s:key name="encr_password"></s:key>
        <s:key name="password">********</s:key>
        <s:key name="realm">elasticsplunk</s:key>
        <s:key name="username">{name}</s:key>
      </s:dict>
    </content>
  </entry>"""


def splunk_error(text):
    return f'<?xml version="1.0" encoding="UTF-8"?>\n<response><messages><msg type="ERROR">{text}</msg></messages>' \
           "</response>\n".encode()


class FakeSplunkd(http.server.BaseHTTPRequestHandler):
    """Answers GETs from the server's script: path -> (status, XML body); records each request."""

    def do_GET(self):
        self.server.seen.append((self.path, self.headers.get("Authorization")))
        status, body = self.server.script.get(self.path, (404, splunk_error("made-up: not found")))
        self.send_response(status)
        self.send_header("Content-Type", "text/xml; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class SecretTest(unittest.TestCase):

    def setUp(self):
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeSplunkd)
        self.httpd.script, self.httpd.seen = {}, []
        thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        thread.start()

        def stop():
            self.httpd.shutdown()
            self.httpd.server_close()
            thread.join(5)

        self.addCleanup(stop)
        self.cluster = config.Cluster("lab", "elasticsearch", ("https://node1.example:9200",), login="api_key")

    def service(self, port=None):
        return config.splunk_service(types.SimpleNamespace(
            splunkd_uri=f"http://127.0.0.1:{port or self.httpd.server_address[1]}", session_key=SESSION_KEY))

    def assertRefused(self, fragment, service=None):
        with self.assertRaises(client.ConfigError) as caught:
            config.read_secret(service or self.service(), self.cluster)
        self.assertIn(fragment, str(caught.exception))
        self.assertNotIn(SECRET, str(caught.exception))
        self.assertNotIn(SESSION_KEY, str(caught.exception))

    def test_reads_the_secret(self):
        self.httpd.script[SECRET_PATH] = (200, feed(credential(SECRET)))
        self.assertEqual(config.read_secret(self.service(), self.cluster), SECRET)
        self.assertEqual(self.httpd.seen, [(SECRET_PATH, f"Splunk {SESSION_KEY}")])

    def test_line_ends_dropped(self):
        self.httpd.script[SECRET_PATH] = (200, feed(credential(SECRET + "\r\n")))
        self.assertEqual(config.read_secret(self.service(), self.cluster), SECRET)

    def test_not_stored(self):
        self.assertRefused("no secret for cluster lab (realm elasticsplunk, name lab, app elasticsplunk) in Splunk's")

    def test_empty(self):
        for value in ("", "\n"):
            with self.subTest(value=value):
                self.httpd.script[SECRET_PATH] = (200, feed(credential(value)))
                self.assertRefused("is empty")

    def test_several(self):
        self.httpd.script[SECRET_PATH] = (200, feed(credential(SECRET), credential(SECRET, app="made-up-app")))
        self.assertRefused("more than one secret")

    def test_another_apps_secret(self):
        self.httpd.script[SECRET_PATH] = (200, feed(credential(SECRET, app="made-up-app")))
        self.assertRefused("no secret for cluster lab (realm elasticsplunk, name lab, app elasticsplunk) in Splunk's "
                           "secret storage, but one from app made-up-app")

    def test_capability_missing(self):
        self.httpd.script[SECRET_PATH] = (403, splunk_error("made-up: permission denied"))
        self.assertRefused("needs the capability list_storage_passwords")

    def test_session_key_refused(self):
        self.httpd.script[SECRET_PATH] = (401, splunk_error("made-up: call not properly authenticated"))
        self.assertRefused("Splunk answered HTTP 401")

    def test_splunkd_unreachable(self):
        self.assertRefused("can't reach splunkd", self.service(closed_port()))

    def test_no_service(self):
        with self.assertRaisesRegex(client.ConfigError, "needs a connection to splunkd"):
            config.read_secret(None, self.cluster)


class MakeClientTest(unittest.TestCase):

    service = types.SimpleNamespace(
        storage_passwords={"elasticsplunk:lab:": types.SimpleNamespace(clear_password=SECRET,
                                                                       access={"app": "elasticsplunk"})})

    def make(self, cluster, service=service):
        with unittest.mock.patch.object(config.elasticsplunk_client, "Client") as Client:
            config.make_client(cluster, service, timeout=5)
        Client.assert_called_once()
        return Client.call_args

    def test_password(self):
        cluster = config.Cluster("lab", "opensearch", ("https://node1.example:9200",), "/made-up/ca.pem", True,
                                 "password", "reader")
        self.assertEqual(self.make(cluster), unittest.mock.call(
            ["https://node1.example:9200"], "opensearch", ca_file="/made-up/ca.pem", verify_certs=True,
            username="reader", password=SECRET, timeout=5))

    def test_api_key(self):
        cluster = config.Cluster("lab", "elasticsearch", ("https://node1.example:9200",), login="api_key")
        self.assertEqual(self.make(cluster).kwargs["api_key"], SECRET)

    def test_no_login_reads_no_secret(self):
        cluster = config.Cluster("lab", "elasticsearch", ("http://node1.example:9200",), verify_certs=False)
        self.assertEqual(self.make(cluster, service=None), unittest.mock.call(
            ["http://node1.example:9200"], "elasticsearch", ca_file=None, verify_certs=False, timeout=5))

    def test_secret_missing(self):
        cluster = config.Cluster("other", "elasticsearch", ("https://node1.example:9200",), login="api_key")
        with self.assertRaisesRegex(client.ConfigError, "no secret for cluster other"):
            self.make(cluster)

    def test_real_client(self):
        cluster = config.Cluster("lab", "elasticsearch", ("https://node1.example:9200",), login="api_key")
        c = config.make_client(cluster, self.service)
        self.assertEqual(c.server, "elasticsearch")
        self.assertNotIn(SECRET, repr(c))

    def test_client_errors_name_the_cluster(self):
        cluster = config.Cluster("lab", "elasticsearch", ("https://node1.example:9200",))
        with unittest.mock.patch.object(config.elasticsplunk_client, "Client",
                                        side_effect=client.ConfigError("made-up problem")):
            with self.assertRaisesRegex(client.ConfigError, "^cluster lab: made-up problem$"):
                config.make_client(cluster)


if __name__ == "__main__":
    unittest.main()
