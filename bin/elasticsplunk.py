# ElasticSplunk
# Search Elasticsearch within Splunk
#
# Written by Bruno Moura <brunotm@gmail.com>
# Ported to Elasticsearch 9, OpenSearch 3, Splunk's newer search command protocol and Python 3.13 by Vegard Wærp
#
"""The ess command: events from a cluster set up in local/elasticsplunk.json, which eaddr names.

- action=search, the default: a query_string query on an index, alias, data stream or pattern, in the search's time
  range, newest first by the timestamp field, paged with a point in time, up to limit events, as Splunk's own
  searches give them.
- action=indices-list: the indices that match index (all by default), with their aliases, shards, replicas, creation
  date and UUID.
- action=cluster-health: the cluster's health.

Each search's time range comes from Splunk. Errors from the cluster, the config or the secret storage end the search
with their message.
"""

import contextlib
import datetime
import json
import re
import sys
import time

from splunklib.searchcommands import Configuration, GeneratingCommand, Option, dispatch, validators

import elasticsplunk_config
from elasticsplunk_client import OPENSEARCH, ClientError, ConfigError, ServerError

ACTIONS = ("search", "indices-list", "cluster-health")
INDEX_SETTINGS = ("index.creation_date", "index.number_of_shards", "index.number_of_replicas", "index.uuid")
ALL_INDICES_HINT = ('OpenSearch refuses a list of all indices when the user may see only some of them: give index=, '
                    'as in index="logs-*"')
PAGE_SIZE = 1000
KEEP_ALIVE = "5m"  # between pages, which Splunk may ask for some time apart
NUMBER = re.compile(r"-?\d+(\.\d+)?\Z")


def refuse_stray_words(words):
    """Refuse words without a name in a command's arguments, which splunklib gives as fieldnames: the commands take
    none, and Splunk splits an unquoted value at its commas, so they may be the rest of an unquoted list."""
    if words:
        raise ConfigError(f"words without a name in the arguments: {' '.join(words)}. A list needs quotes, as in "
                          f'fields="a,b": Splunk splits an unquoted value at its commas')


def flatten(value, prefix="", fields=None):
    """Splunk fields from a document: objects become dotted names, lists (of objects too) several values."""
    if fields is None:
        fields = {}
    if isinstance(value, dict):
        for key, item in value.items():
            flatten(item, f"{prefix}.{key}" if prefix else str(key), fields)
    elif isinstance(value, list):
        for item in value:
            flatten(item, prefix, fields)
    elif value is not None and prefix:
        if isinstance(value, bool):
            value = "true" if value else "false"
        if prefix not in fields:
            fields[prefix] = value
        elif isinstance(fields[prefix], list):
            fields[prefix].append(value)
        else:
            fields[prefix] = [fields[prefix], value]
    return fields


def source_value(source, field):
    """A field's value in a document: a key of its own, or a dotted path through objects."""
    if field in source:
        return source[field]
    value = source
    for part in field.split("."):
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


def epoch(value):
    """Seconds since 1970 from a date as Elasticsearch takes it by default: ISO 8601 text, or milliseconds.

    A date without a time zone is UTC. None for anything else.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value / 1000
    if not isinstance(value, str):
        return None
    text = value.strip()
    if NUMBER.match(text):
        return float(text) / 1000
    try:
        moment = datetime.datetime.fromisoformat(text)
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=datetime.timezone.utc)
    return moment.timestamp()


def search_body(query, tsfield=None, earliest=0, latest=0, includes=None, excludes=None):
    """The search request: query_string, and the time range on tsfield; earliest and latest of 0 are open."""
    filters = [{"query_string": {"query": query}}]
    bounds = {}
    if tsfield and earliest > 0:
        bounds["gte"] = round(earliest * 1000)
    if tsfield and latest > 0:
        bounds["lt"] = round(latest * 1000)  # Splunk's latest time is not part of the range
    if bounds:
        filters.insert(0, {"range": {tsfield: {**bounds, "format": "epoch_millis"}}})
    body = {"query": {"bool": {"filter": filters}}}
    source = {}
    if includes:
        source["includes"] = list(includes)
    if excludes:
        source["excludes"] = list(excludes)
    if source:
        body["_source"] = source
    return body


def mapping_fields(mappings):
    """The dotted names of the fields in GET /<index>/_mapping's answer; multi-fields aren't in documents."""
    names = set()

    def walk(properties, prefix):
        for name, spec in properties.items():
            path = f"{prefix}.{name}" if prefix else name
            if isinstance(spec, dict) and isinstance(spec.get("properties"), dict):
                walk(spec["properties"], path)
            else:
                names.add(path)

    for index in mappings.values():
        properties = ((index if isinstance(index, dict) else {}).get("mappings") or {}).get("properties")
        if isinstance(properties, dict):
            walk(properties, "")
    return sorted(names)


@Configuration()
class ElasticSplunk(GeneratingCommand):
    """ElasticSplunk custom search command"""

    eaddr = Option(require=True, doc="The cluster's name in local/elasticsplunk.json")
    action = Option(require=False, default="search", validate=validators.Set(*ACTIONS),
                    doc="search, indices-list or cluster-health")
    index = Option(require=False, default=None, doc="Index, alias, data stream or pattern")
    tsfield = Option(require=False, default=None, doc="Field holding the event timestamp; default: the cluster's")
    query = Option(require=False, default="*", doc="Query in query_string syntax")
    fields = Option(require=False, default=None, validate=validators.List(), doc="Only include these fields")
    exclude_fields = Option(require=False, default=None, validate=validators.List(), doc="Leave out these fields")
    limit = Option(require=False, default=10000, validate=validators.Integer(minimum=1), doc="Max number of events")
    include_es = Option(require=False, default=False, validate=validators.Boolean(),
                        doc="Add es_index and es_id")
    include_raw = Option(require=False, default=False, validate=validators.Boolean(),
                         doc="Add the document as JSON in _raw")
    no_timestamp = Option(require=False, default=False, validate=validators.Boolean(),
                          doc="No time range or sort; _time is the time of the search")
    convert_timestamp = Option(require=False, default=True, validate=validators.Boolean(),
                               doc="Convert the timestamp field to _time; false puts its value in _time unchanged")
    get_mapping = Option(require=False, default=False, validate=validators.Boolean(),
                         doc="Add every field in the index's mappings, empty where a document has none")

    _warned = False

    def _register(self, fields):
        """Register an event's fields and return it.

        splunklib writes, for each chunk of events, the fields of its first event and those registered through
        add_field. add_field, not gen_record(**fields): a field may be called self.
        """
        for name, value in fields.items():
            self.add_field(fields, name, value)
        return fields

    def generate(self):
        """Generate events to Splunk"""
        try:
            refuse_stray_words(self.fieldnames)
            cluster = elasticsplunk_config.cluster(self.eaddr)
            info = self.metadata.searchinfo
            service = elasticsplunk_config.splunk_service(info) if cluster.login else None
            client = elasticsplunk_config.make_client(cluster, service)
            if self.action == "indices-list":
                yield from self._indices(client)
            elif self.action == "cluster-health":
                health = flatten(client.cluster_health())
                health["_time"] = time.time()
                yield self._register(health)
            else:
                yield from self._search(client, cluster, info)
        except ClientError as error:
            self.logger.error("%s", error)
            self.write_error("{}", str(error))  # the message itself may hold braces
            sys.exit(1)

    def _search(self, client, cluster, info):
        if not self.index:
            raise ConfigError("action=search needs index")
        tsfield = self.tsfield or cluster.tsfield
        timed = not self.no_timestamp
        includes = list(self.fields) if self.fields else None
        if includes and timed and tsfield not in includes:
            includes.append(tsfield)
        body = search_body(self.query, tsfield if timed else None, getattr(info, "earliest_time", 0),
                           getattr(info, "latest_time", 0), includes, self.exclude_fields)
        if self.get_mapping:
            # Registered fields are written for every event, empty where an event has none.
            self._register(dict.fromkeys(mapping_fields(client.mapping(self.index))))
        hits = client.search(self.index, body, sort_field=tsfield if timed else None, order="desc" if timed else "asc",
                             page_size=min(PAGE_SIZE, self.limit), limit=self.limit, keep_alive=KEEP_ALIVE)
        with contextlib.closing(hits):
            for hit in hits:
                yield self._register(self._event(hit, tsfield, timed))

    def _event(self, hit, tsfield, timed):
        source = hit.get("_source")
        if not isinstance(source, dict):
            source = {}
        event = flatten(source)
        if not timed:
            event["_time"] = time.time()
        else:
            value = source_value(source, tsfield)
            moment = epoch(value) if self.convert_timestamp else value
            if moment is not None:
                event["_time"] = moment
            elif not self._warned:
                self._warned = True
                self.write_warning("{}", f"some events have no {tsfield} that ess can read as a time: their _time "
                                         "is empty")
        if self.include_es:
            event["es_index"] = hit.get("_index")
            event["es_id"] = hit.get("_id")
        if self.include_raw:
            event["_raw"] = json.dumps(source, ensure_ascii=False)
        return event

    def _indices(self, client):
        pattern = self.index or "*"
        try:
            settings = client.index_settings(pattern, INDEX_SETTINGS)
            aliases = client.aliases(pattern)
        except ServerError as error:
            if error.status == 403 and not self.index and client.server == OPENSEARCH:
                # First: Splunk shows only a message's first 256 characters
                raise ServerError(f"{ALL_INDICES_HINT}. {error}", error.status, error.error_type) from error
            raise
        now = time.time()
        for name in sorted(settings):
            values = (settings[name] if isinstance(settings[name], dict) else {}).get("settings") or {}
            names = (aliases.get(name) if isinstance(aliases.get(name), dict) else {}).get("aliases") or {}
            yield self._register({
                "_time": now, "name": name, "aliases": sorted(names),
                "creation_date": values.get("index.creation_date"),
                "number_of_shards": values.get("index.number_of_shards"),
                "number_of_replicas": values.get("index.number_of_replicas"), "uuid": values.get("index.uuid"),
            })


dispatch(ElasticSplunk, sys.argv, sys.stdin, sys.stdout, __name__)
