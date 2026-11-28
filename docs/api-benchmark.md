# Safe NetWatch API benchmark

The benchmark harness sends bounded HTTP **GET** requests only. It does not start scans, captures, policy runs, or other active network operations.

## Target boundary

- The default target is loopback (127.0.0.1); loopback HTTP and HTTPS are allowed without extra flags.
- A non-loopback target requires the explicit --allow-remote flag and an HTTPS URL. Use this only for an organization-approved staging NetWatch service.
- URLs containing embedded credentials, queries, or fragments are rejected. The API path must be a local absolute path without a host, query, or fragment.
- HTTP redirects are not followed. A 3xx response is counted as an error so X-NetWatch-Key cannot be forwarded to another origin.
- The harness keeps the existing limits: at most 500 requests, concurrency at most 32, a 10-second request timeout, and a 2 MB response-read cap.

The harness is not a network scanner. Choose a read-only NetWatch GET endpoint, use only an approved service, and do not point it at arbitrary hosts or networks.

## API-key handling

The optional API key is read only from the NETWATCH_API_KEY environment variable. It is never accepted as a command-line argument, so it does not appear in shell history or the process argument list. Control characters and whitespace are rejected before a request is created. The key is not included in the benchmark report.

For an authenticated local benchmark, enter the key without echoing it:

~~~bash
read -rsp "NetWatch API key: " NETWATCH_API_KEY
export NETWATCH_API_KEY
printf '\n'
python3 scripts/benchmark_api.py \
  --base-url http://127.0.0.1:8000 \
  --path /api/inventory
unset NETWATCH_API_KEY
~~~

## Local and staging examples

A loopback benchmark needs no remote opt-in:

~~~bash
python3 scripts/benchmark_api.py \
  --base-url http://127.0.0.1:8000 \
  --path /api/health
~~~

For a remote staging service, use HTTPS and explicitly acknowledge the remote target:

~~~bash
read -rsp "NetWatch API key: " NETWATCH_API_KEY
export NETWATCH_API_KEY
printf '\n'
python3 scripts/benchmark_api.py \
  --base-url https://staging.example.test \
  --allow-remote \
  --path /api/inventory
unset NETWATCH_API_KEY
~~~

Replace the example host only with the exact staging service approved for the test. Keep the benchmark path read-only. Do not use this option to test third-party systems or expand network scope.
