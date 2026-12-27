"""Cluster settings for the ElasticSplunk commands, and their secrets from Splunk's secret storage.

The clusters are set up in the app's ``local/elasticsplunk.json``, one entry per cluster under the name that searches
give as ``eaddr``; ``default/elasticsplunk.json`` is an example, and README.md, "Configuration", lists the settings.
Hosts and TLS settings come only from there, never from a search.

The password or API key is never in the file. It is in Splunk's secret storage, in this app, with realm
``elasticsplunk`` and the cluster's name as its name. The commands read it through a connection to splunkd of their
own, bound to this app with owner ``nobody``, with the search's session key; reading it needs the capability
``list_storage_passwords``.

Error messages name clusters, settings and files, never a setting's value: a value may be a secret put in the wrong
place.
"""

import dataclasses
import http.client
import json
import os
import re
import urllib.parse

import splunklib.binding
import splunklib.client

import elasticsplunk_client
from elasticsplunk_client import ConfigError

APP = "elasticsplunk"
REALM = "elasticsplunk"
CONFIG_FILE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "local", "elasticsplunk.json")

# A cluster's name is part of its secret's name, realm:name:, and of a REST path: no colons or slashes.
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
SETTINGS = {"server", "hosts", "ca_file", "verify_certs", "login", "username", "tsfield", "allow_update"}
SECRET_SETTINGS = {"password", "api_key", "apikey", "secret", "token"}
LOGINS = {"password", "api_key"}


@dataclasses.dataclass(frozen=True)
class Cluster:
    """One cluster's settings; never its secret."""

    name: str
    server: str
    hosts: tuple
    ca_file: str = None
    verify_certs: bool = True
    login: str = None
    username: str = None
    tsfield: str = "@timestamp"
    allow_update: bool = False  # whether essupdate may write to the cluster


def _name_problem(name):
    if not isinstance(name, str) or not NAME.match(name):
        return "a name is 1 to 64 letters, digits, '_', '.' or '-', starting with a letter or digit"
    return None


def _cluster(name, entry, where):
    def fail(problem):
        raise ConfigError(f"{where}, cluster {name}: {problem}")

    if not isinstance(entry, dict):
        fail("not a JSON object")
    for key in entry:
        if key in SECRET_SETTINGS:
            fail(f"'{key}' doesn't belong in the file: the password or API key goes into Splunk's secret storage")
        if key not in SETTINGS:
            fail(f"unknown setting {key[:40]!r}")

    server = entry.get("server")
    if server not in (elasticsplunk_client.ELASTICSEARCH, elasticsplunk_client.OPENSEARCH):
        fail(f"'server' is {elasticsplunk_client.ELASTICSEARCH} or {elasticsplunk_client.OPENSEARCH}")

    hosts = entry.get("hosts")
    if not isinstance(hosts, list) or not hosts or not all(isinstance(host, str) for host in hosts):
        fail("'hosts' is a list of URLs")
    for host in hosts:
        try:
            elasticsplunk_client._base_url(host)
        except ConfigError:
            fail("each of 'hosts' is an http or https URL with a host name, and no login, query or fragment")

    ca_file = entry.get("ca_file")
    if ca_file is not None:
        if not isinstance(ca_file, str) or not os.path.isabs(ca_file):
            fail("'ca_file' is an absolute path")
        if not os.path.isfile(ca_file):
            fail("'ca_file' isn't a file")

    verify_certs = entry.get("verify_certs", True)
    if not isinstance(verify_certs, bool):
        fail("'verify_certs' is true or false")

    login = entry.get("login")
    username = entry.get("username")
    if login is not None and login not in LOGINS:
        fail("'login' is password or api_key")
    if login == "api_key" and server != elasticsplunk_client.ELASTICSEARCH:
        fail("'login' api_key is for Elasticsearch; OpenSearch's API tokens aren't supported")
    if login == "password":
        if not isinstance(username, str) or not username:
            fail("'login' password needs a 'username'")
    elif username is not None:
        fail("'username' goes with 'login' password")
    if login is not None and any(urllib.parse.urlsplit(host.strip()).scheme.lower() != "https" for host in hosts):
        fail("a login goes only over https")

    tsfield = entry.get("tsfield", "@timestamp")
    if not isinstance(tsfield, str) or not tsfield:
        fail("'tsfield' is a field name")

    allow_update = entry.get("allow_update", False)
    if not isinstance(allow_update, bool):
        fail("'allow_update' is true or false")

    return Cluster(name, server, tuple(hosts), ca_file, verify_certs, login, username, tsfield, allow_update)


def load(path=CONFIG_FILE):
    """All clusters in the file, by name."""
    where = os.path.basename(path)
    try:
        with open(path, encoding="utf-8") as f:
            config = json.load(f)
    except FileNotFoundError:
        raise ConfigError(f"no {path}: the clusters are set up there (README.md, Configuration)") from None
    except OSError as e:
        raise ConfigError(f"can't read {path}: {e.strerror}") from None
    except UnicodeDecodeError:
        raise ConfigError(f"{where}: not UTF-8") from None
    except json.JSONDecodeError as e:
        raise ConfigError(f"{where}: not valid JSON: {e.msg}, line {e.lineno} column {e.colno}") from None
    if not isinstance(config, dict):
        raise ConfigError(f"{where}: not a JSON object of clusters")

    clusters = {}
    for name, entry in config.items():
        problem = _name_problem(name)
        if problem:
            raise ConfigError(f"{where}: cluster {name[:70]!r}: {problem}")
        clusters[name] = _cluster(name, entry, where)
    return clusters


def cluster(name, path=CONFIG_FILE):
    """The cluster that a search names in eaddr."""
    problem = _name_problem(name)
    if problem:
        raise ConfigError(f"eaddr names a cluster in local/elasticsplunk.json; {problem}")
    clusters = load(path)
    if name not in clusters:
        raise ConfigError(f"no cluster {name} in {os.path.basename(path)}")
    return clusters[name]


def splunk_service(searchinfo):
    """A connection to splunkd, bound to this app with owner nobody, with the search's session key.

    searchinfo is the search's metadata from Splunk: splunkd_uri and session_key.
    """
    uri = getattr(searchinfo, "splunkd_uri", None)
    token = getattr(searchinfo, "session_key", None)
    try:
        parts = urllib.parse.urlsplit(uri.strip()) if isinstance(uri, str) else None
        port = parts.port if parts else None
    except ValueError:
        parts = None
    if not parts or parts.scheme not in ("http", "https") or not parts.hostname or not port or not token:
        raise ConfigError("Splunk didn't pass the splunkd address and session key that reading a secret needs")
    return splunklib.client.Service(scheme=parts.scheme, host=parts.hostname, port=port, app=APP, owner="nobody",
                                    token=token)


def read_secret(service, cluster):
    """The cluster's password or API key from Splunk's secret storage, without line ends at its end."""
    what = f"secret for cluster {cluster.name} (realm {REALM}, name {cluster.name}, app {APP})"
    if service is None:
        raise ConfigError(f"reading the {what} needs a connection to splunkd")
    try:
        # The entity's name is realm:name:, as splunklib's StoragePasswords.delete() builds it.
        entity = service.storage_passwords[f"{REALM}:{cluster.name}:"]
        # Splunk may also give a secret that another app shares with all apps: refused below.
        app = (entity.access or {}).get("app")
        secret = entity.clear_password
    except KeyError:
        raise ConfigError(f"no {what} in Splunk's secret storage (README.md, Configuration)") from None
    except splunklib.client.AmbiguousReferenceException:
        raise ConfigError(f"Splunk has more than one {what}") from None
    except splunklib.binding.HTTPError as e:
        if e.status == 403:
            raise ConfigError(f"reading the {what} needs the capability list_storage_passwords") from None
        raise ConfigError(f"can't read the {what}: Splunk answered HTTP {e.status}") from None
    except (OSError, http.client.HTTPException) as e:
        raise ConfigError(f"can't reach splunkd to read the {what}: {e or type(e).__name__}") from None
    if app != APP:
        raise ConfigError(f"no {what} in Splunk's secret storage, but one from app {str(app)[:80]} "
                          "(README.md, Configuration)")
    if isinstance(secret, str):
        secret = secret.rstrip("\r\n")
    if not isinstance(secret, str) or not secret:
        raise ConfigError(f"the {what} is empty")
    return secret


def make_client(cluster, service=None, **options):
    """A client for the cluster. When it logs in, its secret is read through service (see splunk_service).

    options go to elasticsplunk_client.Client: timeout, connect_timeout, pool.
    """
    login = {}
    if cluster.login == "password":
        login = {"username": cluster.username, "password": read_secret(service, cluster)}
    elif cluster.login == "api_key":
        login = {"api_key": read_secret(service, cluster)}
    try:
        return elasticsplunk_client.Client(list(cluster.hosts), cluster.server, ca_file=cluster.ca_file,
                                           verify_certs=cluster.verify_certs, **login, **options)
    except ConfigError as e:
        raise ConfigError(f"cluster {cluster.name}: {e}") from None
