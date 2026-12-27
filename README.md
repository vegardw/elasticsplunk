ElasticSplunk Search Command
====================================================

A Search command to explore Elasticsearch data within Splunk.

**State:** being ported to Elasticsearch 9, OpenSearch 3 and Wazuh 5's index, on Splunk Enterprise with Python 3.13.
So far the bundled splunklib and urllib3 are current releases, the commands are registered for Splunk's newer search
command protocol, and `bin/elasticsplunk_client.py` talks to all three servers over urllib3. The commands themselves
aren't ported yet and don't use it: `esscorrelate` and `essupdate` don't compile, and the examples below describe the
old options.

# Requirements
- Splunk Enterprise with Python 3.13: `default/commands.conf` sets `python.required = 3.13`. Developed for 10.9.

# Currently supported
- Multiple node search
- Index Specification
- SSL connections
- Scroll searches
- Fields to include
- Splunk timepicker values
- Relative time values
- Timestamp field specification
- Index listing "action=indices-list"
- Cluster health "action=cluster-health"

# Included libraries
- splunklib from splunk-sdk-python 3.0.2, and urllib3 2.8.1. Each comes with its `.dist-info` folder from the
  release's wheel: splunklib reads its own version from it for every request to Splunk.
- elasticsearch-py 6.0.0.

# Tests
From the repository root, with Python 3.13:

```
python3 -I -B -m unittest discover -s tests
```

`-I` leaves out installed packages, so the tests see only the libraries in `bin/`; `-B` keeps `.pyc` files out of the
app. The tests check that the bundled libraries match their releases (each file against the wheel's `RECORD`, and the
licence files), and that `default/commands.conf` uses only settings Splunk allows with `chunked = true`. They try the
client in `bin/elasticsplunk_client.py` against a fake and against local servers on 127.0.0.1: paging, failover,
errors, and TLS with a made-up CA, for which they need the `openssl` command (skipped without it).

# Examples

## Search:

When searching with the ess command, it uses by default the Splunk timepicker provided time range unless the earliest and latest parameters are specified.</br>
When earliest and latest parameters are specified this will be the effective range for the search, even though the range below the search bar shows the one from the timepicker.

### Using the Splunk timepicker provided time range
```
|ess eaddr="https://node1:9200,https://node2:9200" index=indexname tsfield="@timestamp" query="field:value AND host:host*"
```

### Using the earliest and latest parameters
```
|ess eaddr="https://node1:9200,https://node2:9200" index=indexname tsfield="@timestamp" latest=now earliest="now-24h" query="field:value AND host:host*"
```

## List indices
```
|ess eaddr="https://node1:9200,https://node2:9200" action=indices-list"
```

## Cluster health
```
|ess eaddr="https://node1:9200,https://node2:9200" action=cluster-health"
```

## Correlation
```
<splunk command> | esscorrelate correlate_fields="src_ip,dest_ip" eaddr="https://node1:9200,https://node2:9200" index=indexname tsfield="@timestamp" query="field:value AND host:host*"
```

### Update Elasticsearch document
```
|ess eaddr="https://node:9200" index=indexname tsfield="@timestamp" query="field:value" include_es=true | eval newfield="foo" | essupdate
```

`essupdate` changes documents, so it is registered with `is_risky = true`: Splunk Web warns when a link or URL opens
a search that uses it. Searches typed in by hand get no warning.

Written by Bruno Moura <brunotm@gmail.com>  
Changes and additional commands by Vegard Wærp <vegardw@gmail.com>
