ElasticSplunk
====================================================

Search commands that query Elasticsearch, OpenSearch and Wazuh's index from Splunk:

- `ess` searches a cluster;
- `esscorrelate` adds the matching documents to each record, like `lookup`;
- `essupdate` writes fields of the records back into their documents.

**State:** version 1.0.1, for Elasticsearch 9, OpenSearch 3 and Wazuh 5's index, on Splunk Enterprise or Splunk
Free with Python 3.13. Tested against fake servers and on Splunk 10.9, Enterprise and Free, against Elasticsearch 9.6
and OpenSearch 3.10; `ess` also against Wazuh 5.0's index, on Enterprise. Searches written for 0.2 need changes: each
command's section lists the options that are gone. The commands use Splunk's newer search command protocol and
reach the servers over the bundled urllib3.

# Requirements
- Splunk Enterprise or Splunk Free with Python 3.13: `default/commands.conf` sets `python.required = 3.13`.
  Developed for 10.9.

# Installation
A package is the app's folder, `elasticsplunk`, with `bin`, `default`, `metadata`, `static`, `README.md` and the
licence files, without `tests`. From a clone of this repository:

```
git -c tar.umask=0022 archive --format=tar.gz --prefix=elasticsplunk/ -o elasticsplunk-1.0.1.tgz HEAD -- \
    bin default metadata static README.md LICENSE LICENSE_splunk-sdk-python.txt LICENSE_urllib3.txt
```

Install it as any app from a file (Splunk Web: Apps, Manage Apps, Install app from file), then set up the clusters.

# Configuration
Each cluster has an entry in the app's `local/elasticsplunk.json`, under the name that searches give as `eaddr`.
`default/elasticsplunk.json` is an example to copy. Hosts and TLS settings come only from this file: a search can't
name other hosts or turn certificate checks off.

| Setting | Value | Default |
| --- | --- | --- |
| `server` | `elasticsearch` or `opensearch`; Wazuh's index is `opensearch` | required |
| `hosts` | the cluster's URLs, tried in turn; `https://` for a login | required |
| `ca_file` | absolute path to the CA certificates, PEM | Python's default CAs |
| `verify_certs` | `false` turns the certificate and host name checks off | `true` |
| `login` | `password` (with `username`) or `api_key` (Elasticsearch only) | no login |
| `username` | the user for `login` `password` | |
| `tsfield` | the timestamp field | `@timestamp` |
| `allow_update` | `true` lets `essupdate` write to the cluster | `false` |

A cluster's name has up to 64 letters, digits, `_`, `.` and `-`, and starts with a letter or digit. A wrong
`server` makes `ess`'s searches fail, as their paths differ between the servers, with a message that asks whether
`server` is right.

The password or API key never goes into the file: it goes into Splunk's secret storage, in this app, with realm
`elasticsplunk` and the cluster's name as its name. For an Elasticsearch API key, store the `encoded` value from the
create API key response. To store it for the cluster `lab-wazuh` from a file that only you can read (line ends at the
end of the file are dropped):

```
curl -k -u admin https://localhost:8089/servicesNS/nobody/elasticsplunk/storage/passwords \
    -d realm=elasticsplunk -d name=lab-wazuh --data-urlencode password@/path/to/secret-file
```

`curl` asks for the admin password. `-k` skips the check of splunkd's certificate: leave it out if your system trusts
that certificate for `localhost`. To change the secret, post `password` alone to
`…/storage/passwords/elasticsplunk:lab-wazuh:`. Delete the file afterwards.

The commands read the secret with the search's own session key, so a role that runs them needs the capability
`list_storage_passwords`, which can read every secret the role can see. Splunk Free has no logins: splunkd answers
requests without one, and gives every secret, in clear, to whatever reaches its management port (8089 by default).
Keep that port where only trusted programs reach it.

# The ess command
`ess` searches a cluster set up in `local/elasticsplunk.json`, in the search's time range from Splunk's time range
picker.

| Option | Value | Default |
| --- | --- | --- |
| `eaddr` | the cluster's name | required |
| `action` | `search`, `indices-list` or `cluster-health` | `search` |
| `index` | an index, alias, data stream or pattern; required for `search` | all indices, for `indices-list` |
| `query` | a query in the query string syntax | `*` |
| `tsfield` | the timestamp field | the cluster's `tsfield` |
| `fields`, `exclude_fields` | fields to include or to leave out, separated by commas, in quotes | all |
| `limit` | the most events | 10000 |
| `include_es` | adds `es_index` and `es_id` | `false` |
| `include_raw` | adds the document as JSON in `_raw` | `false` |
| `no_timestamp` | no time range or sort; `_time` is the time of the search | `false` |
| `convert_timestamp` | `false` puts the timestamp field's value in `_time` unchanged | `true` |
| `get_mapping` | adds every field in the index's mappings, empty where an event has none | `false` |

- Events come newest first, as from Splunk's own searches, so `limit` keeps the latest; they are paged with a point
  in time. With `no_timestamp=true` they come in index order.
- Objects become dotted field names, lists several values; `true` and `false` stay words.
- A list of fields needs quotes: Splunk splits an unquoted value at its commas, so `fields=message,host.name` gives
  `ess` only `message`. Words without a name in the arguments, which can be the rest of such a list, stop the command
  with a message.
- The timestamp is read as ISO 8601 text, or as milliseconds since 1970, Elasticsearch's default formats; a time
  without a zone is UTC. Events whose timestamp can't be read have an empty `_time`, with a warning.
- An error ends the search with its message. Splunk shows only the message's first 256 characters; the whole
  message is in the app's log, `index=_internal source=*elasticsplunk.log`.
- The old options `earliest`, `latest`, `stype`, `scan`, `use_ssl` and `verify_certs` are gone: the time range comes
  from Splunk, hosts and TLS settings from the configuration, and indices have had no mapping types since
  Elasticsearch 7.

The user in the configuration needs these permissions on the cluster:

| Action | Elasticsearch | OpenSearch |
| --- | --- | --- |
| `search` | index privilege `read` | action group `read` |
| `search` with `get_mapping=true` | also `view_index_metadata` | also `indices:admin/mappings/get` |
| `indices-list` | index privilege `view_index_metadata` | `indices:monitor/settings/get` and `indices:admin/aliases/get` |
| `cluster-health` | cluster privilege `monitor` | `cluster:monitor/health` |

On OpenSearch, a user with these permissions on only some indices needs `index=` with `indices-list`. Without it,
`ess` asks about all indices, OpenSearch refuses the whole request, and the message says to give `index=`.
Elasticsearch lists only the indices the user may see.

# The esscorrelate command
`esscorrelate` adds to each record the documents whose fields match the record's, like `lookup` with a cluster set up
in `local/elasticsplunk.json` as the table, in the search's time range.

| Option | Value | Default |
| --- | --- | --- |
| `eaddr` | the cluster's name | required |
| `index` | an index, alias, data stream or pattern | required |
| `correlate_fields` | the record's fields to match, separated by commas, in quotes; `record_field=index_field` where the names differ | required |
| `match_any` | a document matches on any of the fields, not all | `false` |
| `return_mv` | one record with every hit's values in each `es.` field, not a record per hit | `false` |
| `query` | a query in the query string syntax, besides the fields | `*` |
| `tsfield` | the timestamp field | the cluster's `tsfield` |
| `fields`, `exclude_fields` | the documents' fields to include or to leave out, separated by commas, in quotes | all |
| `limit` | the most hits per record, up to 10000 | 10000 |
| `include_es` | adds `es._index` and `es._id` | `false` |
| `include_raw` | adds the document as JSON in `es._raw` | `false` |
| `no_timestamp` | no time range, sort or `es._time` | `false` |
| `convert_timestamp` | adds `es._time`, the document's timestamp | `true` |

- The record comes out unchanged, `_time` included, with the document's fields added as `es.<name>` (for example
  `es.source.ip`): once per hit, newest first, or once with `return_mv=true`. A record with no hits comes out once,
  as it came, and so does a record without values for the fields it needs: all of them, or one with
  `match_any=true`.
- A field with several values matches on any of them. Values match as the index's `match` query reads them: a
  keyword field must equal the value, a text field matches on its words. A value the field's type can't take, such
  as `-` in an `ip` field, matches nothing.
- One search per record, with no point in time: hits beyond the index's result window, 10,000 by default, aren't
  returned. Records with the same values are searched once: the hits of the last 1,000 sets of values are kept,
  up to 20,000 hits in all.
- `esscorrelate` runs on the search head, where the configuration and the secrets are.
- Lists need quotes, and words without a name stop the command, as with `ess`.
- An error ends the search, as with `ess`: Splunk shows the message's first 256 characters, the app's log all of it.
- The old options `earliest`, `latest`, `stype`, `scan`, `use_ssl` and `verify_certs` are gone, as from `ess`.

The user in the configuration needs the index privilege `read` (Elasticsearch) or the action group `read`
(OpenSearch) on `index`.

# The essupdate command
`essupdate` writes fields of each record into the document that the record names, as a partial update. It writes
only to a cluster whose entry in `local/elasticsplunk.json` has `"allow_update": true`, typically a second entry for
the same cluster with a user who may write.

| Option | Value | Default |
| --- | --- | --- |
| `eaddr` | the cluster's name; its entry allows updates | required |
| `fields` | the record's fields to write, separated by commas, in quotes | required |
| `index` | the index of every document, whatever the records hold | each record's `index_field` |
| `index_field` | the record's field with its document's index | `es_index` |
| `id_field` | the record's field with its document's ID | `es_id` |
| `max_updates` | the most updates in one search | 1000 |

- The documents come from `ess include_es=true`, whose `es_index` and `es_id` name each event's document. `index`
  is one index, not a pattern.
- Only the fields in `fields` are written; the rest of the document stays as it is. A dotted name is written as
  objects: `host.owner` as `{"host": {"owner": …}}`. A field a record lacks, or has empty, is left out, and a record
  with none of them passes on without an update. A field with several values is written as a list.
- Values go as text, as Splunk holds them: the index's mapping decides what they become.
- Each record comes out unchanged, with `es_result` (the server's `updated`, or `noop` when nothing changed) and
  `es_version` added.
- A failed update, such as a missing document, a refusal or a cluster that doesn't answer, ends the search with
  the number of records updated before it, then the error. Updates already sent stay written, and an update whose
  answer didn't come may have been written too. As with `ess`, Splunk shows the message's first 256 characters, the
  app's log all of it.
- At most `max_updates` updates per search: the search stops before the next one. Raise it for a larger job.
- `essupdate` runs on the search head, where the configuration and the secrets are, and not on Splunk's previews.
- Only `admin` may run it (`metadata/default.meta`). To let another role run it, an admin adds to the app's
  `metadata/local.meta`:

  ```
  [commands/essupdate]
  access = read : [ admin, editors ], write : [ admin ]
  export = system
  ```

- It is registered with `is_risky = true`: Splunk Web warns when a link or URL opens a search that uses it. Searches
  typed in by hand get no warning.
- The old options `stype`, `stype_field`, `tsfield`, `exclude_fields`, `include_es`, `include_raw`,
  `convert_timestamp`, `force_refresh`, `use_ssl` and `verify_certs` are gone: the record passes on instead of the
  document, indices have had no mapping types since Elasticsearch 7, and hosts and TLS settings come from the
  configuration.

The user in the configuration needs:

| | Elasticsearch | OpenSearch |
| --- | --- | --- |
| On the documents' indices | the index privilege `index` | the action group `index` |
| Where updates add fields | also `auto_configure` | nothing more |
| On the cluster | nothing | `indices:data/write/bulk` |

- On Elasticsearch, `index` alone lets an update add a field to an index, but not to a data stream, and
  Elasticsearch's docs deprecate that: they say to grant `auto_configure` for it. OpenSearch's `index` includes
  mapping changes.
- OpenSearch writes each update that changes a document as a bulk request of one, which needs the cluster
  permission. It is in the action group `cluster_composite_ops`, which also grants alias changes and reindexing.
- `write`, on either server, also allows deleting documents.

# Included libraries
- splunklib from splunk-sdk-python 3.0.2, and urllib3 2.8.1. Each comes with its `.dist-info` folder from the
  release's wheel: splunklib reads its own version from it for every request to Splunk.

# Tests
From the repository root, with Python 3.13:

```
python3 -I -B -m unittest discover -s tests
```

`-I` leaves out installed packages, so the tests see only the libraries in `bin/`; `-B` keeps `.pyc` files out of the
app. The tests check that the bundled libraries match their releases (each file against the wheel's `RECORD`, and the
licence files), and that `default/commands.conf` uses only settings Splunk allows with `chunked = true`. They try the
client in `bin/elasticsplunk_client.py` against a fake and against local servers on 127.0.0.1: paging, failover,
errors, and TLS with a made-up CA, for which they need the `openssl` command (skipped without it). They try the
settings in `bin/elasticsplunk_config.py` with made-up files, and the reading of secrets through splunklib against a
fake splunkd on 127.0.0.1; its answers follow Splunk's REST API reference, not yet a real Splunk's. They run `ess`,
`esscorrelate` and `essupdate` as Splunk does, from a copy of the app with Splunk's messages on standard input,
against a fake cluster on 127.0.0.1, and check that the search's session key appears in no output or log.

Splunk AppInspect 4.4 (`splunk-appinspect inspect`) finds no failures in the package. Its warnings are about Splunk
Cloud, Python 2, search head clusters and the bundled libraries' code.

# Examples

## Search
```
| ess eaddr=lab index=logs-* query="level:error AND host.name:web*"
| ess eaddr=lab index=logs-* fields="message,host.name" limit=500 include_es=true
```

## List indices
```
| ess eaddr=lab action=indices-list index=logs-*
```

## Cluster health
```
| ess eaddr=lab action=cluster-health
```

## Correlation
```
<splunk search> | esscorrelate eaddr=lab index=alerts-* correlate_fields="src_ip=source.ip" query="event.kind:alert"
<splunk search> | esscorrelate eaddr=lab index=logs-* correlate_fields="src_ip=source.ip,dest_ip=destination.ip" match_any=true return_mv=true fields=user.name
```

## Update
```
| ess eaddr=lab index=tickets-* query="state:open" include_es=true | eval state="closed" | essupdate eaddr=lab-writer fields=state
| ess eaddr=lab index=tickets-* include_es=true limit=5000 | eval owner="alice", state="assigned" | essupdate eaddr=lab-writer fields="owner,state" max_updates=5000
```

Written by Bruno Moura <brunotm@gmail.com>  
Changes and additional commands by Vegard Wærp <vegardw@gmail.com>
