ElasticSplunk Search Command
====================================================

A Search command to explore Elasticsearch data within Splunk.

**State:** being ported to Elasticsearch 9, OpenSearch 3 and Wazuh 5's index, on Splunk Enterprise with Python 3.13.
So far the bundled splunklib and urllib3 are current releases, the commands are registered for Splunk's newer search
command protocol, `bin/elasticsplunk_client.py` talks to all three servers over urllib3, and
`bin/elasticsplunk_config.py` reads the clusters' settings and secrets (Configuration, below). The commands themselves
aren't ported yet and use neither: `esscorrelate` and `essupdate` don't compile, and the examples below describe the
old options.

# Requirements
- Splunk Enterprise with Python 3.13: `default/commands.conf` sets `python.required = 3.13`. Developed for 10.9.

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

A cluster's name has up to 64 letters, digits, `_`, `.` and `-`, and starts with a letter or digit.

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
`list_storage_passwords`, which can read every secret the role can see. On Splunk Free everyone is admin and can read
them all.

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
errors, and TLS with a made-up CA, for which they need the `openssl` command (skipped without it). They try the
settings in `bin/elasticsplunk_config.py` with made-up files, and the reading of secrets through splunklib against a
fake splunkd on 127.0.0.1; its answers follow Splunk's REST API reference, not yet a real Splunk's.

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
