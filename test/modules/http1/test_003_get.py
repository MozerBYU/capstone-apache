import re
import subprocess
import socket

import pytest

from .env import H1Conf


class TestGet:
    @staticmethod
    def _openssl_is_at_least_3_2() -> bool:
        p = subprocess.run(["openssl", "version"], capture_output=True, text=True)
        if p.returncode != 0:
            return False
        m = re.search(r'OpenSSL\s+(\d+)\.(\d+)\.(\d+)', p.stdout)
        if not m:
            return False
        return (int(m.group(1)), int(m.group(2)), int(m.group(3))) >= (3, 2, 0)

    @pytest.fixture(autouse=True, scope='class')
    def _class_scope(self, env):
        H1Conf(env).add_vhost_cgi(
            proxy_self=True
        ).add_vhost_test1(
            proxy_self=True
        ).install()
        assert env.apache_restart() == 0

    # check SSL environment variables from CGI script
    def test_h1_003_01(self, env):
        url = env.mkurl("https", "cgi", "/hello.py")
        r = env.curl_get(url)
        assert r.response["status"] == 200
        assert r.response["json"]["protocol"] == "HTTP/1.1"
        assert r.response["json"]["https"] == "on"
        tls_version = r.response["json"]["ssl_protocol"]
        assert tls_version in ["TLSv1.2", "TLSv1.3"]

    # basic regression: var is present and either empty or numeric
    def test_h1_003_02(self, env):
        url = env.mkurl("https", "cgi", "/hello.py")
        r = env.curl_get(url, options=["--http1.1"])
        assert r.response["status"] == 200
        rtt = r.response["json"]["ssl_handshake_rtt"]
        assert isinstance(rtt, str)
        assert rtt == "" or re.fullmatch(r"[0-9]+", rtt)

    # OpenSSL < 3.2 path: API is unavailable, variable must be empty
    def test_h1_003_03(self, env):
        if self._openssl_is_at_least_3_2():
            pytest.skip("OpenSSL >= 3.2; this checks the pre-3.2 fallback only")
        url = env.mkurl("https", "cgi", "/hello.py")
        r = env.curl_get(url, options=["--http1.1"])
        assert r.response["status"] == 200
        assert r.response["json"]["ssl_handshake_rtt"] == ""

    # force TLS 1.2 where RTT may be unavailable (SSL_get_handshake_rtt returns 0)
    def test_h1_003_04(self, env):
        url = env.mkurl("https", "cgi", "/hello.py")
        r = env.curl_get(url, options=["--http1.1", "--tlsv1.2", "--tls-max", "1.2"])
        if r.exit_code != 0:
            pytest.skip(f"cannot force TLSv1.2 in this environment: {r.stderr.strip()}")
        assert r.response["status"] == 200
        assert r.response["json"]["ssl_protocol"] == "TLSv1.2"
        rtt = r.response["json"]["ssl_handshake_rtt"]
        assert rtt == "" or re.fullmatch(r"[0-9]+", rtt)

    # wrong TLS version (< 1.2): handshake should fail, otherwise RTT should be empty
    def test_h1_003_05(self, env):
        url = env.mkurl("https", "cgi", "/hello.py")
        r = env.curl_get(url, options=["--http1.1", "--tlsv1.1", "--tls-max", "1.1"])
        if r.exit_code != 0:
            # Expected for a forced legacy TLS handshake against stricter server settings.
            env.httpd_error_log.ignore_recent(lognos=[
                "AH10373"   # SSL handshake was not completed
            ])
            assert r.response is None or r.response["status"] != 200
            return
        assert r.response["status"] == 200
        assert r.response["json"]["ssl_protocol"] in ["TLSv1", "TLSv1.1"]
        assert r.response["json"]["ssl_handshake_rtt"] == ""
