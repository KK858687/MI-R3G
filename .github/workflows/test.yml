name: Tests

on:
  push:
  pull_request:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  host:
    runs-on: ubuntu-24.04
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: actions/setup-node@v4
        with:
          node-version: '22'
      - name: Install host build dependencies
        env:
          DEBIAN_FRONTEND: noninteractive
        run: |
          timeout --kill-after=15s 5m sudo apt-get -o Acquire::Retries=3 update
          timeout --kill-after=15s 10m sudo apt-get -o Acquire::Retries=3 install --no-install-recommends -y build-essential cmake git pkg-config ca-certificates libjson-c-dev libcrypt-dev python3
      - name: Frontend and deployment contracts
        run: node tests/run.mjs
      - name: Python build and test-harness regressions
        run: python3 -m unittest discover -s tests -p 'test_*.py' -v
      - name: Native C build, syntax, and sanitizer tests
        run: bash tests/host.sh
      - name: Isolated CGI integration with real libuci and shadow authentication
        timeout-minutes: 5
        run: sudo bash tests/cgi-sandbox.sh
