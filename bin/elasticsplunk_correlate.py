# vim: set fileencoding=utf-8:
# ElasticSplunkCorrelate
# streaming command that correlates a chosen field from a pipeline with Elasticsearch
#
# Written by Vegard Wærp, heavily based on ElasticSplunk by Bruno Moura
# Ported to Elasticsearch 9, OpenSearch 3, Splunk's newer search command protocol and Python 3.13 by Vegard Wærp
#
"""The esscorrelate command: for each record in the pipeline, the documents of a cluster set up in
local/elasticsplunk.json (eaddr) whose fields match the record's correlation fields.

- correlate_fields: the record's fields to match, each with the index's name for it after an equals sign where the
  names differ ("src_ip=source.ip,user"). All must match, or one with match_any=true. A field with several values
  matches on any of them; a record without values for the fields it needs isn't searched.
- One search per record, on index, in the search's time range, newest first, up to limit hits (at most 10,000, the
  servers' default result window). Records with the same values are searched once: the last CACHE_SIZE sets of
  values are kept.
- The record itself comes out unchanged, with the hits' fields added as es.<name>: once for each hit, or once with
  each es. field holding the values of all hits (return_mv=true). A record with no hits comes out once, as it came.

Errors from the cluster, the config or the secret storage end the search with their message.
"""

import collections
import copy
import json
import sys

from splunklib.searchcommands import Configuration, Option, StreamingCommand, dispatch, validators

import elasticsplunk_config
from elasticsplunk import epoch, flatten, refuse_stray_words, search_body, source_value  # ess runs only as __main__
from elasticsplunk_client import ClientError, ConfigError

PREFIX = "es."
MAX_HITS = 10000  # index.max_result_window's default on both servers
CACHE_SIZE = 1000  # sets of values whose hits are kept
CACHE_HITS = 20000  # hits kept in all, 60 MiB or so for alerts of 30 fields; the newest search's hits always stay


def correlation_fields(names):
    """(record field, index field) pairs from correlate_fields' entries: "name" or "record_name=index_name"."""
    pairs = []
    for entry in names or ():
        parts = [part.strip() for part in entry.split("=")]
        if len(parts) > 2 or not all(parts):
            raise ConfigError(f"correlate_fields: {entry!r} is a field name, or record_field=index_field")
        pairs.append((parts[0], parts[-1]))
    if not pairs:
        raise ConfigError("correlate_fields names no fields")
    return pairs


def record_values(record, field):
    """A record field's values, without empty ones: Splunk gives a multivalue field as a list."""
    value = record.get(field)
    values = value if isinstance(value, list) else [value]
    return tuple(v for v in values if v not in (None, ""))


def correlation_clauses(pairs, record, match_any):
    """The query clauses that match the record, and the values they use; None when the record isn't searched."""
    used = [(index_field, record_values(record, record_field)) for record_field, index_field in pairs]
    if match_any:
        used = [(field, values) for field, values in used if values]
    if not used or not all(values for _, values in used):
        return None, None
    clauses = []
    for field, values in used:
        # lenient: a value the field's type can't take, such as "-" in an ip field, matches nothing, not an error
        matches = [{"match": {field: {"query": value, "lenient": True}}} for value in values]
        clauses.append(matches[0] if len(matches) == 1 else {"bool": {"should": matches, "minimum_should_match": 1}})
    if match_any and len(clauses) > 1:
        clauses = [{"bool": {"should": clauses, "minimum_should_match": 1}}]
    return clauses, tuple(used)


def remember(cache, key, hits_fields, max_sets=CACHE_SIZE, max_hits=CACHE_HITS):
    """Keep a search's hits in the cache, newest last, dropping the oldest while more than max_sets sets of values or
    more than max_hits hits in all are kept."""
    cache[key] = hits_fields
    total = sum(len(hits) for hits in cache.values())
    while len(cache) > 1 and (len(cache) > max_sets or total > max_hits):
        _, dropped = cache.popitem(last=False)
        total -= len(dropped)


def merge(hits_fields):
    """One set of fields from several hits' fields: each field's values in the hits' order."""
    merged = {}
    for fields in hits_fields:
        for name, value in fields.items():
            merged.setdefault(name, []).extend(value if isinstance(value, list) else [value])
    return {name: values[0] if len(values) == 1 else values for name, values in merged.items()}


@Configuration(distributed=False)  # the config and the secrets are on the search head
class ElasticSplunkCorrelate(StreamingCommand):
    """For each record, the documents whose fields match its correlation fields."""

    eaddr = Option(require=True, doc="The cluster's name in local/elasticsplunk.json")
    index = Option(require=True, doc="Index, alias, data stream or pattern")
    correlate_fields = Option(require=True, validate=validators.List(),
                              doc="Record fields to match, as record_field=index_field where the names differ")
    match_any = Option(require=False, default=False, validate=validators.Boolean(),
                       doc="Match on any of the correlation fields, not all")
    return_mv = Option(require=False, default=False, validate=validators.Boolean(),
                       doc="One record with multivalue es. fields, instead of one record per hit")
    tsfield = Option(require=False, default=None, doc="Field holding the event timestamp; default: the cluster's")
    query = Option(require=False, default="*", doc="Query in query_string syntax, besides the correlation")
    fields = Option(require=False, default=None, validate=validators.List(), doc="Only include these fields")
    exclude_fields = Option(require=False, default=None, validate=validators.List(), doc="Leave out these fields")
    limit = Option(require=False, default=MAX_HITS, validate=validators.Integer(minimum=1, maximum=MAX_HITS),
                   doc="Max number of hits per record")
    include_es = Option(require=False, default=False, validate=validators.Boolean(),
                        doc="Add es._index and es._id")
    include_raw = Option(require=False, default=False, validate=validators.Boolean(),
                         doc="Add the document as JSON in es._raw")
    no_timestamp = Option(require=False, default=False, validate=validators.Boolean(),
                          doc="No time range, sort or es._time")
    convert_timestamp = Option(require=False, default=True, validate=validators.Boolean(),
                               doc="Add es._time, the hit's timestamp in seconds")

    _run = None  # what the whole run shares, across Splunk's chunks of records: see _setup

    def _register(self, record):
        """Register a record's fields and return it: splunklib writes, for each chunk, the fields of its first record
        and those registered through add_field."""
        for name, value in record.items():
            self.add_field(record, name, value)
        return record

    def stream(self, records):
        try:
            yield from self._correlate(records)
        except ClientError as error:
            self.logger.error("%s", error)
            self.write_error("{}", str(error))  # the message itself may hold braces
            sys.exit(1)

    def _setup(self):
        """The settings, the request body without the correlation, and the cache; the client comes with the first
        search. Splunk sends the records in chunks, and stream() runs once for each."""
        refuse_stray_words(self.fieldnames)
        cluster = elasticsplunk_config.cluster(self.eaddr)
        info = self.metadata.searchinfo
        tsfield = self.tsfield or cluster.tsfield
        timed = not self.no_timestamp
        includes = list(self.fields) if self.fields else None
        if includes and timed and tsfield not in includes:
            includes.append(tsfield)
        base = search_body(self.query, tsfield if timed else None, getattr(info, "earliest_time", 0),
                           getattr(info, "latest_time", 0), includes, self.exclude_fields)
        return {"pairs": correlation_fields(self.correlate_fields), "cluster": cluster, "info": info,
                "tsfield": tsfield, "timed": timed, "base": base, "client": None, "cache": collections.OrderedDict()}

    def _search(self, run, clauses):
        if run["client"] is None:
            service = elasticsplunk_config.splunk_service(run["info"]) if run["cluster"].login else None
            run["client"] = elasticsplunk_config.make_client(run["cluster"], service)
        body = copy.deepcopy(run["base"])
        body["query"]["bool"]["filter"].extend(clauses)
        hits = run["client"].search_page(self.index, body, sort_field=run["tsfield"] if run["timed"] else None,
                                         order="desc", size=self.limit)
        return [self._hit_fields(hit, run["tsfield"], run["timed"]) for hit in hits]

    def _correlate(self, records):
        if self._run is None:
            self._run = self._setup()
        run, cache = self._run, self._run["cache"]
        for record in records:
            clauses, key = correlation_clauses(run["pairs"], record, self.match_any)
            if clauses is None:
                yield self._register(dict(record))
                continue
            if key in cache:
                cache.move_to_end(key)
                hits_fields = cache[key]
            else:
                hits_fields = self._search(run, clauses)
                remember(cache, key, hits_fields)
            if not hits_fields:
                yield self._register(dict(record))
            elif self.return_mv:
                yield self._register({**record, **merge(hits_fields)})
            else:
                for fields in hits_fields:
                    yield self._register({**record, **fields})

    def _hit_fields(self, hit, tsfield, timed):
        source = hit.get("_source")
        if not isinstance(source, dict):
            source = {}
        fields = {PREFIX + name: value for name, value in flatten(source).items()}
        if timed and self.convert_timestamp:
            moment = epoch(source_value(source, tsfield))
            if moment is not None:
                fields[PREFIX + "_time"] = moment
        if self.include_es:
            fields[PREFIX + "_index"] = hit.get("_index")
            fields[PREFIX + "_id"] = hit.get("_id")
        if self.include_raw:
            fields[PREFIX + "_raw"] = json.dumps(source, ensure_ascii=False)
        return fields


dispatch(ElasticSplunkCorrelate, sys.argv, sys.stdin, sys.stdout, __name__)
