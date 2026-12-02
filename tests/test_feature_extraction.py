import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from backend.app.services.feature_extraction import FEATURE_NAMES, extract_features

def test_normal_url_features():
    features = extract_features("https://example.com/path?q=one#top")
    assert features["uses_https"] == 1
    assert features["hostname_length"] == len("example.com")
    assert features["path_length"] == len("/path")
    assert features["query_length"] == len("q=one")
    assert list(features) == FEATURE_NAMES

def test_multiple_subdomains():
    assert extract_features("a.b.shop.example.com")["count_subdomains"] == 3

def test_ip_address_and_port():
    features = extract_features("http://192.0.2.1:8080/login")
    assert features["has_ip_address"] == 1
    assert features["has_port"] == 1

def test_punycode_and_special_indicators():
    features = extract_features("http://xn--e1afmkfd.example/verify%20account@")
    assert features["has_punycode"] == 1
    assert features["count_at_symbols"] == 1
    assert features["count_percent_symbols"] == 1
    assert features["has_suspicious_keyword"] == 1

def test_unicode_hostname_is_recognized_as_punycode():
    assert extract_features("https://пример.рф/login")["has_punycode"] == 1

def test_url_without_scheme_and_malformed_input_are_safe():
    assert extract_features("example.com/path")["hostname_length"] == len("example.com")
    assert len(extract_features("http://[broken")) == len(FEATURE_NAMES)

def test_shortener_match_is_host_aware():
    assert extract_features("https://bit.ly/abc")["has_url_shortener"] == 1
    assert extract_features("https://notbit.ly.example/path")["has_url_shortener"] == 0

def test_shannon_entropy_calculation():
    from backend.app.services.feature_extraction import calculate_shannon_entropy
    assert calculate_shannon_entropy("") == 0.0
    normal_entropy = calculate_shannon_entropy("google.com")
    dga_entropy = calculate_shannon_entropy("x89f2a93c7z1v4k9.xyz")
    assert dga_entropy > normal_entropy
    assert dga_entropy > 3.8

def test_homograph_and_punycode_detection():
    from backend.app.services.feature_extraction import detect_homograph
    res_normal = detect_homograph("paypal.com")
    assert res_normal["is_homograph"] is False
    res_punycode = detect_homograph("xn--pple-43d.com")
    assert res_punycode["is_homograph"] is True
    assert res_punycode["has_punycode"] is True

def test_indonesian_threat_lexicon_detection():
    from backend.app.services.feature_extraction import extract_advanced_heuristics
    res = extract_advanced_heuristics("http://dana-kaget-bansos-bri.xyz/login")
    assert res["is_suspicious_tld"] is True
    assert "bansos" in res["indonesian_keywords_detected"]
    assert "dana" in res["indonesian_keywords_detected"]
    assert res["indonesian_threat_count"] >= 3

def test_safe_unshortener_service():
    from backend.app.services.unshortener import SafeUnshortener
    unshortener = SafeUnshortener()
    assert unshortener.is_known_shortener("https://s.id/bansos") is True
    assert unshortener.is_known_shortener("https://bit.ly/promo") is True
    assert unshortener.is_known_shortener("https://tr.ee/Ngs91K") is True
    assert unshortener.is_known_shortener("https://github.com") is False
    res = unshortener.resolve("https://example.com/normal-path")
    assert res["resolved_url"] == "https://example.com/normal-path"
    assert res["is_shortened_service"] is False


def test_safe_unshortener_head_405_falls_back_to_streamed_get(monkeypatch):
    from backend.app.services import unshortener as unshortener_mod
    from backend.app.services.unshortener import SafeUnshortener

    class FakeResp:
        def __init__(self, status_code, location=None):
            self.status_code = status_code
            self.headers = {"Location": location} if location else {}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def head(self, url, headers=None):
            return FakeResp(405)

        def stream(self, method, url, headers=None):
            assert method == "GET"
            if url == "https://tr.ee/Ngs91K":
                return FakeResp(302, "https://5af9442ae9.nxcli.io/paygor/auth/log.php")
            return FakeResp(200)

    monkeypatch.setattr(unshortener_mod.httpx, "Client", FakeClient)
    res = SafeUnshortener().resolve("https://tr.ee/Ngs91K")
    assert res["is_shortened_service"] is True
    assert res["redirect_occurred"] is True
    assert res["hop_count"] == 1
    assert res["resolved_url"] == "https://5af9442ae9.nxcli.io/paygor/auth/log.php"


def test_v2_fuzzy_typosquat_and_strip_scheme():
    from backend.app.services.feature_extraction import extract_v2_tabular_features, strip_scheme
    assert strip_scheme("HTTPS://Example.COM/Path") == "Example.COM/Path"
    assert strip_scheme("http://portal.unsil.ac.id/info") == "portal.unsil.ac.id/info"

    spoof_feats = extract_v2_tabular_features("https://g00gle-security.com/verify")
    assert len(spoof_feats) == 26
    assert spoof_feats["typosquat_similarity"] == 1.0
    assert spoof_feats["is_official_brand"] == 0

    official_feats = extract_v2_tabular_features("https://accounts.google.com/signin")
    assert official_feats["is_official_brand"] == 1
    assert official_feats["typosquat_similarity"] == 0.0

    acad_feats = extract_v2_tabular_features("http://portal.unsil.ac.id/akademik?id=12")
    assert acad_feats["is_official_tld"] == 1
    assert acad_feats["query_length"] == len("id=12")


def test_gambling_judol_heuristics_and_false_positive_guards():
    from backend.app.services.feature_extraction import extract_advanced_heuristics

    for judol_url in [
        "https://slotgacor88.com/",
        "https://slot88maxwin.net/",
        "https://togelonline77.org/",
        "https://zeusmaxwin88.id/",
        "https://mposlot777.com/",
        "https://sbobet88indo.com/",
        "https://hoki138.com/",
        "https://cuan88.vip/",
        "https://kampus.ac.id/slot-gacor/",
    ]:
        adv = extract_advanced_heuristics(judol_url)
        assert adv["is_gambling_judol"] is True, f"Expected judol detection for {judol_url}"

    for safe_url in [
        "https://docs.vuejs.org/guide/components/slots.html",
        "https://bandarlampungkota.go.id/layanan",
        "https://judith-portfolio.com/",
        "https://prejudice-study.org/notes",
        "https://pragmatic-programmer.com/books",
        "https://pmb.univ.ac.id/daftar-slot-ujian",
        "https://allrecipes.com/recipe/habanero-salsa",
    ]:
        adv = extract_advanced_heuristics(safe_url)
        assert adv["is_gambling_judol"] is False, f"False positive judol detection for {safe_url}"

    editorial = extract_advanced_heuristics("https://www.detik.com/berita/d-12345/polisi-blokir-situs-slot-gacor")
    assert editorial["gambling_editorial_context"] is True


