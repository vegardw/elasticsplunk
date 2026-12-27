"""HTTP client for Elasticsearch, OpenSearch and Wazuh's index (wazuh-indexer), on urllib3.

One small client for all three servers, through their REST APIs:

- several hosts of one cluster, tried in turn when a host can't be reached or answers 502, 503 or 504;
- TLS with certificate checks on by default, and an optional CA file;
- login with a username and password (Basic), or an Elasticsearch API key (``ApiKey``), sent only over https;
- JSON in and out; errors become ClientError, whose message is meant for Splunk's search page;
- the caller names the server type, Elasticsearch or OpenSearch (wazuh-indexer is OpenSearch), so the client needs
  no monitoring permission to find out; when the server lacks that type's point-in-time paths, the error asks
  whether the type is right;
- results paged with a point in time and ``search_after``, sorted by a field and ``_shard_doc``.

Limits: OpenSearch takes ``_shard_doc`` from 3.3.0. Redirects aren't followed.
"""

import base64
import json
import logging
import urllib.parse

import urllib3

ELASTICSEARCH = "elasticsearch"
OPENSEARCH = "opensearch"

# Statuses that mean another host of the cluster may do better.
FAILOVER_STATUSES = {502, 503, 504}
MAX_REASON = 500
# How both servers answer, with HTTP 400, a path they don't have.
NO_HANDLER = "no handler found for uri"

log = logging.getLogger("ElasticSplunk.client")


class ClientError(Exception):
    """An error whose message can be shown in Splunk."""


class ConfigError(ClientError):
    """The client's settings can't work."""


class ConnectionFailed(ClientError):
    """No host of the cluster could be reached."""


class ServerError(ClientError):
    """A server answered with an error."""

    def __init__(self, message, status=None, error_type=None):
        super().__init__(message)
        self.status = status
        self.error_type = error_type


class Response:
    """A decoded response: status, headers (case-insensitive), JSON body and the host that sent it."""

    def __init__(self, status, headers, body, host):
        self.status = status
        self.headers = headers
        self.body = body
        self.host = host


def _base_url(host):
    """Turn a host such as https://node1:9200 or https://proxy/elastic into a base URL without a trailing slash."""
    try:
        url = urllib3.util.parse_url(host)
    except urllib3.exceptions.LocationParseError as error:
        raise ConfigError(f"not a host URL: {host!r}") from error
    if url.scheme not in ("http", "https"):
        raise ConfigError(f"a host needs http:// or https://: {host!r}")
    if url.auth:
        raise ConfigError("a host URL must not hold a username or password")
    if url.query or url.fragment or not url.host:
        raise ConfigError(f"not a host URL: {host!r}")
    port = f":{url.port}" if url.port else ""
    path = (url.path or "").rstrip("/")
    return f"{url.scheme}://{url.host}{port}{path}"


def _index_path(index):
    """Quote an index name or pattern for a URL path; commas, wildcards and remote-cluster colons stay."""
    if not index or index in (".", ".."):
        raise ConfigError(f"not an index name: {index!r}")
    return urllib.parse.quote(index, safe=",*:")


def _error_message(host, status, body, raw):
    if isinstance(body, dict) and "error" in body:
        error = body["error"]
        if isinstance(error, dict):
            error_type = error.get("type")
            reason = error.get("reason") or ""
            return f"{host}: HTTP {status}: {error_type}: {reason}"[:MAX_REASON], error_type
        return f"{host}: HTTP {status}: {error}"[:MAX_REASON], None
    text = raw.decode("utf-8", "replace").strip()
    return f"{host}: HTTP {status}: {text}"[:MAX_REASON], None


class Client:
    """A client for one cluster; server is ELASTICSEARCH or OPENSEARCH."""

    def __init__(self, hosts, server, *, username=None, password=None, api_key=None, ca_file=None,
                 verify_certs=True, timeout=60.0, connect_timeout=10.0, pool=None):
        if server not in (ELASTICSEARCH, OPENSEARCH):
            raise ConfigError(f"the server type is {ELASTICSEARCH} or {OPENSEARCH}, not {server!r}")
        self.server = server
        if isinstance(hosts, str):
            hosts = [hosts]
        self._hosts = [_base_url(host) for host in hosts]
        if not self._hosts:
            raise ConfigError("no hosts")

        self._headers = {"Accept": "application/json", "Content-Type": "application/json"}
        if api_key and (username or password):
            raise ConfigError("give either a username and password or an API key, not both")
        if password and not username:
            raise ConfigError("a password needs a username")
        if username or api_key:
            if any(host.startswith("http://") for host in self._hosts):
                raise ConfigError("a login is sent only over https")
            if api_key:
                # http.client's error for such a header value would show the key.
                if not all("!" <= c <= "~" for c in api_key):
                    raise ConfigError("the API key holds a space, a line break or another character that an HTTP "
                                      "header can't carry")
                self._headers["Authorization"] = f"ApiKey {api_key}"
            else:
                credentials = f"{username}:{password or ''}".encode("utf-8")
                self._headers["Authorization"] = "Basic " + base64.b64encode(credentials).decode("ascii")

        if pool is None:
            pool = urllib3.PoolManager(
                cert_reqs="CERT_REQUIRED" if verify_certs else "CERT_NONE",
                ca_certs=ca_file if verify_certs else None,
                timeout=urllib3.Timeout(connect=connect_timeout, read=timeout),
                retries=False,
            )
        self._pool = pool
        self._current = 0

    def __repr__(self):
        return f"Client({self._hosts!r})"

    def request(self, method, path, body=None, params=None):
        """Send a request to the first host that answers, starting with the last one that did.

        Returns a Response with the decoded JSON body. Raises ConnectionFailed when no host answers, and ServerError
        for an answer with an error status or a body that isn't JSON.
        """
        if not path.startswith("/"):
            raise ValueError("path must start with /")
        if params:
            path += "?" + urllib.parse.urlencode(params, quote_via=urllib.parse.quote)
        data = json.dumps(body).encode("utf-8") if body is not None else None
        failures = []
        for attempt in range(len(self._hosts)):
            index = (self._current + attempt) % len(self._hosts)
            host = self._hosts[index]
            try:
                raw = self._pool.request(method, host + path, body=data, headers=self._headers,
                                         redirect=False, retries=False)
            except (urllib3.exceptions.HTTPError, OSError) as error:
                log.debug("%s %s%s failed: %s", method, host, path, error)
                failures.append(f"{host}: {error}")
                continue
            if raw.status in FAILOVER_STATUSES and attempt + 1 < len(self._hosts):
                log.debug("%s %s%s: HTTP %s", method, host, path, raw.status)
                failures.append(f"{host}: HTTP {raw.status}")
                continue
            self._current = index
            return self._decode(host, raw)
        raise ConnectionFailed("no host answered: " + "; ".join(failures))

    @staticmethod
    def _decode(host, raw):
        try:
            body = json.loads(raw.data) if raw.data else None
        except ValueError:
            body = None
        if raw.status >= 300:
            message, error_type = _error_message(host, raw.status, body, raw.data or b"")
            raise ServerError(message, raw.status, error_type)
        if not isinstance(body, dict):
            raise ServerError(f"{host}: HTTP {raw.status}: the answer is not a JSON object", raw.status)
        return Response(raw.status, raw.headers, body, host)

    # Calls beyond searching need more than read access: on Elasticsearch, view_index_metadata for the index ones and
    # monitor for cluster health; on OpenSearch, the actions named with each.

    def mapping(self, index):
        """The mappings of an index or pattern, by index (OpenSearch: indices:admin/mappings/get)."""
        return self.request("GET", f"/{_index_path(index)}/_mapping").body

    def index_settings(self, index, names):
        """Settings by index, flat (index.uuid and the like) (OpenSearch: indices:monitor/settings/get)."""
        return self.request("GET", f"/{_index_path(index)}/_settings/{','.join(names)}",
                            params={"flat_settings": "true"}).body

    def aliases(self, index):
        """The aliases of an index or pattern, by index (OpenSearch: indices:admin/aliases/get)."""
        return self.request("GET", f"/{_index_path(index)}/_alias").body

    def cluster_health(self):
        """The cluster's health (OpenSearch: cluster:monitor/health)."""
        return self.request("GET", "/_cluster/health").body

    def _typed_request(self, method, path, **kwargs):
        """A request on a path that only this server type has. If the server has no such path, the error asks
        whether the server type is right, before the server's message: Splunk shows only a message's first 256
        characters."""
        try:
            return self.request(method, path, **kwargs)
        except ServerError as error:
            if error.status == 400 and NO_HANDLER in str(error):
                raise ServerError(f"Is server in elasticsplunk.json right for this cluster? It says {self.server}. "
                                  f"{error}", error.status, error.error_type) from error
            raise

    def open_pit(self, index, keep_alive="1m"):
        """Open a point in time on an index or pattern; returns its ID."""
        params = {"keep_alive": keep_alive}
        if self.server == ELASTICSEARCH:
            return self._typed_request("POST", f"/{_index_path(index)}/_pit", params=params).body["id"]
        return self._typed_request("POST", f"/{_index_path(index)}/_search/point_in_time",
                                   params=params).body["pit_id"]

    def close_pit(self, pit_id):
        if self.server == ELASTICSEARCH:
            self._typed_request("DELETE", "/_pit", body={"id": pit_id})
        else:
            self._typed_request("DELETE", "/_search/point_in_time", body={"pit_id": [pit_id]})

    def update(self, index, doc_id, doc):
        """A partial update of one document: doc's fields are merged into it, objects field by field.

        index is one index, not a pattern, list or remote cluster; doc_id is quoted whole. Returns the server's
        answer, whose result is updated or noop. Needs Elasticsearch's index privilege index or write; OpenSearch's
        indices:data/write/update (action groups index and write) and, as it writes an update that changes the
        document as a bulk request of one, the cluster permission indices:data/write/bulk. A missing document is a
        ServerError (404).
        """
        if not isinstance(index, str) or any(c in index for c in "*,:"):
            raise ConfigError(f"an update goes to one index, not {index!r}")
        if not isinstance(doc_id, str) or not doc_id:
            raise ConfigError("an update needs a document ID")
        path = f"/{_index_path(index)}/_update/{urllib.parse.quote(doc_id, safe='')}"
        return self.request("POST", path, body={"doc": doc}).body

    def search(self, index, body=None, *, sort_field=None, order="asc", page_size=1000, limit=None,
               keep_alive="1m"):
        """Yield the hits of a search on an index or pattern, page by page, until limit hits or the last one.

        body holds the query and any other search settings; pit, sort, size, search_after and track_total_hits are
        set here. Hits are sorted by sort_field, when given, then by _shard_doc, both in order. A sort field missing
        from an index sorts as an empty date there. The point in time is closed when the hits run out, when the
        caller stops early and on errors. Shard failures and timeouts raise ServerError, rather than giving partial
        results.
        """
        if order not in ("asc", "desc"):
            raise ValueError("order is asc or desc")
        if page_size < 1 or (limit is not None and limit < 0):
            raise ValueError("page_size must be positive and limit not negative")
        sort = [{"_shard_doc": order}]
        if sort_field:
            sort.insert(0, {sort_field: {"order": order, "unmapped_type": "date"}})
        return self._pages(index, body, sort, page_size, limit, keep_alive)

    def search_page(self, index, body=None, *, sort_field=None, order="asc", size=10):
        """The first size hits of a single search on an index or pattern, without a point in time.

        For searches whose hits fit in one page: size can't pass index.max_result_window, 10,000 by default. body as
        for search; size and track_total_hits are set here, and sort when sort_field is given (an unmapped field sorts
        as an empty date). Shard failures and timeouts raise ServerError.
        """
        if order not in ("asc", "desc"):
            raise ValueError("order is asc or desc")
        if size < 0:
            raise ValueError("size must not be negative")
        request = dict(body or {})
        request.update(size=size, track_total_hits=False)
        if sort_field:
            request["sort"] = [{sort_field: {"order": order, "unmapped_type": "date"}}]
        response = self.request("POST", f"/{_index_path(index)}/_search", body=request)
        _check_complete(response)
        return response.body["hits"]["hits"]

    def _pages(self, index, body, sort, page_size, limit, keep_alive):
        search_after = None
        returned = 0
        pit_id = self.open_pit(index, keep_alive)
        try:
            while limit is None or returned < limit:
                request = dict(body or {})
                size = page_size if limit is None else min(page_size, limit - returned)
                request.update(pit={"id": pit_id, "keep_alive": keep_alive}, sort=sort, size=size,
                               track_total_hits=False)
                if search_after is not None:
                    request["search_after"] = search_after
                response = self.request("POST", "/_search", body=request)
                _check_complete(response)
                pit_id = response.body.get("pit_id") or pit_id
                hits = response.body["hits"]["hits"]
                if not hits:
                    break
                for hit in hits:
                    yield hit
                returned += len(hits)
                search_after = hits[-1]["sort"]
        finally:
            try:
                self.close_pit(pit_id)
            except ClientError as error:
                # The point in time expires after keep_alive anyway.
                log.debug("closing point in time failed: %s", error)


def _check_complete(response):
    if response.body.get("timed_out"):
        raise ServerError(f"{response.host}: the search timed out")
    shards = response.body.get("_shards") or {}
    if shards.get("failed"):
        failures = shards.get("failures") or [{}]
        reason = failures[0].get("reason") or {}
        detail = f"{reason.get('type')}: {reason.get('reason')}" if isinstance(reason, dict) else str(reason)
        raise ServerError(f"{response.host}: {shards['failed']} shards failed: {detail}"[:MAX_REASON])
