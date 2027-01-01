from apps.api.main import _SDK_SCRIPT_ALLOWED_ORIGINS, _sdk_script_headers


def test_sdk_script_cors_reflects_only_exact_allowlisted_origins():
    for allowed in (
        "https://fogrescue-akshat.centralindia.cloudapp.azure.com",
        "https://muhurat.amplify.app",
        "https://sentineltrace.4.188.117.135.sslip.io",
    ):
        headers = _sdk_script_headers(allowed)
        assert headers["Access-Control-Allow-Origin"] == allowed
        assert headers["Vary"] == "Origin"


def test_sdk_script_cors_does_not_reflect_unlisted_or_suffix_origins():
    for origin in (
        "https://attacker.example",
        "https://fogrescue-akshat.centralindia.cloudapp.azure.com.attacker.example",
        "https://sub.fogrescue-akshat.centralindia.cloudapp.azure.com",
        "https://muhurat.amplify.app.attacker.example",
        "https://sub.muhurat.amplify.app",
        "null",
    ):
        headers = _sdk_script_headers(origin)
        assert "Access-Control-Allow-Origin" not in headers


def test_sdk_script_allowlist_is_exact_first_party_consumers():
    assert _SDK_SCRIPT_ALLOWED_ORIGINS == frozenset({
        "https://fogrescue-akshat.centralindia.cloudapp.azure.com",
        "https://muhurat.amplify.app",
        "https://sentineltrace.4.188.117.135.sslip.io",
    })
