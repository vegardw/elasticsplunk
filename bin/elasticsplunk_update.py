# vim: set fileencoding=utf-8:
# ElasticSplunkUpdate
# streaming command that updates an Elasticsearch document with fields from Splunk
#
# Written by Vegard Wærp, heavily based on ElasticSplunk by Bruno Moura
# Ported to Elasticsearch 9, OpenSearch 3, Splunk's newer search command protocol and Python 3.13 by Vegard Wærp
#
"""The essupdate command: for each record, a partial update of the document it names, on a cluster set up in
local/elasticsplunk.json (eaddr) whose entry has "allow_update": true.

- The document: the index in index=, or else the record's es_index (index_field), and the ID in its es_id
  (id_field), as ess include_es=true gives them.
- Only the record's fields named in fields are written, a dotted name as objects ("a.b" as {"a": {"b": ...}}); the
  rest of the document stays as it is. Fields a record lacks or has empty are left out, and a record with none of
  them passes on without an update.
- Each record comes out unchanged, with es_result (the server's updated or noop) and es_version added.
- At most max_updates updates per search, 1000 by default: the search stops before the next one.

Errors from the cluster, the config or the secret storage, and a failed update, end the search with their message;
a failed update's message starts with the number of records updated before it. Updates already sent stay written,
and an update whose answer didn't come may have been written too.
"""

import sys

from splunklib.searchcommands import Configuration, Option, StreamingCommand, dispatch, validators

import elasticsplunk_config
from elasticsplunk import refuse_stray_words  # ess runs only as __main__
from elasticsplunk_client import ClientError, ConfigError, ServerError

RESULT, VERSION = "es_result", "es_version"
MAX_UPDATES = 1000


def update_fields(fields, index_field, id_field):
    """The names in fields, checked: each written field once, none of Splunk's or the command's own."""
    names = [name.strip() for name in fields or ()]
    if not names or not all(names):
        raise ConfigError("fields names the record's fields to write, as in fields=\"status,owner\"")
    for name in names:
        if name.startswith("_") or any(not part for part in name.split(".")):
            raise ConfigError(f"fields: {name!r} can't be written: a field starting with _ or with an empty part")
        if name in (index_field, id_field, RESULT, VERSION):
            raise ConfigError(f"fields: {name!r} names the document or the result, not a field to write")
    if len(set(names)) < len(names):
        raise ConfigError("fields names a field twice")
    for name in names:
        for other in names:
            if other.startswith(name + "."):
                raise ConfigError(f"fields: {name!r} and {other!r} would both write {name!r}")
    return names


def partial_document(record, names):
    """The update's document: the named fields the record has values for, dotted names as objects."""
    doc = {}
    for name in names:
        value = record.get(name)
        if isinstance(value, list):
            value = [v for v in value if v != ""] or None
        if value is None or value == "":
            continue
        *parents, last = name.split(".")
        target = doc
        for part in parents:
            target = target.setdefault(part, {})
        target[last] = value
    return doc


def single_value(record, field):
    """A record field's one value, or None when it has none; several values are an error."""
    value = record.get(field)
    if isinstance(value, list):
        values = [v for v in value if v != ""]
        if len(values) > 1:
            raise ClientError(f"a record has several values in {field}")
        value = values[0] if values else None
    return value or None


@Configuration(distributed=False)  # the config and the secrets are on the search head
class ElasticSplunkUpdate(StreamingCommand):
    """For each record, a partial update of the document it names."""

    eaddr = Option(require=True, doc="The cluster's name in local/elasticsplunk.json; its entry allows updates")
    fields = Option(require=True, validate=validators.List(), doc="The record's fields to write into the document")
    index = Option(require=False, default=None, doc="The index of every document; default: each record's index_field")
    index_field = Option(require=False, default="es_index", doc="The record's field with its document's index")
    id_field = Option(require=False, default="es_id", doc="The record's field with its document's ID")
    max_updates = Option(require=False, default=MAX_UPDATES, validate=validators.Integer(minimum=1),
                         doc="The most updates in one search")

    _run = None  # what the whole run shares, across Splunk's chunks of records: see _setup

    def _register(self, record):
        """Register a record's fields and return it: splunklib writes, for each chunk, the fields of its first record
        and those registered through add_field."""
        for name, value in record.items():
            self.add_field(record, name, value)
        return record

    def stream(self, records):
        try:
            yield from self._update(records)
        except ClientError as error:
            self.logger.error("%s", error)
            self.write_error("{}", str(error))  # the message itself may hold braces
            sys.exit(1)

    def _setup(self):
        """The settings and the count of updates; the client comes with the first update. Splunk sends the records in
        chunks, and stream() runs once for each."""
        refuse_stray_words(self.fieldnames)
        names = update_fields(self.fields, self.index_field, self.id_field)
        cluster = elasticsplunk_config.cluster(self.eaddr)
        if not cluster.allow_update:
            raise ConfigError(f"cluster {cluster.name} doesn't allow updates: its entry in elasticsplunk.json needs "
                              "\"allow_update\": true")
        return {"names": names, "cluster": cluster, "client": None, "updated": 0}

    def _update(self, records):
        if self._run is None:
            self._run = self._setup()
        run = self._run
        for record in records:
            doc = partial_document(record, run["names"])
            if not doc:
                yield self._register(dict(record))
                continue
            index = self.index or single_value(record, self.index_field)
            doc_id = single_value(record, self.id_field)
            if index is None:
                raise ClientError(f"a record has no index in {self.index_field}, and index isn't given "
                                  f"({run['updated']} records updated before it)")
            if doc_id is None:
                raise ClientError(f"a record has no document ID in {self.id_field} "
                                  f"({run['updated']} records updated before it)")
            if run["updated"] >= self.max_updates:
                raise ConfigError(f"max_updates={self.max_updates} reached: no more updates in this search, "
                                  f"{run['updated']} done. Raise max_updates to update more")
            if run["client"] is None:
                info = self.metadata.searchinfo
                service = elasticsplunk_config.splunk_service(info) if run["cluster"].login else None
                run["client"] = elasticsplunk_config.make_client(run["cluster"], service)
            try:
                answer = run["client"].update(index, doc_id, doc)
            except ClientError as error:
                # The count first: Splunk shows only a message's first 256 characters.
                message = f"{run['updated']} records updated before this error. {error}"
                if isinstance(error, ServerError):
                    raise ServerError(message, error.status, error.error_type) from error
                raise type(error)(message) from error
            run["updated"] += 1
            yield self._register({**record, RESULT: answer.get("result"), VERSION: answer.get("_version")})


dispatch(ElasticSplunkUpdate, sys.argv, sys.stdin, sys.stdout, __name__)
