import json
import socket
import ssl
from unittest.mock import patch
from django.test import Client, TestCase
from django.urls import reverse

from .dataset import extract, load_metadata, load_records
from .ml import predict, study
from .models import ScanRecord
from .security import analyze_url


class PhishGuardTests(TestCase):
    def test_real_dataset_domain_unique_and_ml_metrics(self):
        records = load_records()
        meta = load_metadata()
        self.assertEqual(len(records), 2000)
        self.assertEqual(meta["selected_records"], 2000)
        self.assertEqual(len({r["domain"] for r in records}), 2000)

        _, winner, scores, counts, _ = study()
        self.assertEqual(counts["total"], 2000)
        self.assertEqual(len(scores), 4)
        for s in scores:
            self.assertIn("roc_auc", s)
            self.assertIn("confusion", s)
        self.assertIn(winner, [s["name"] for s in scores])

    def test_malformed_urls_and_ssrf_blocked(self):
        for bad in [
            "file:///etc/passwd",
            "https://",
            "https://user:pw@example.org",
            "javascript:alert(1)",
            "https://example.org/with space",
            "not a url",
        ]:
            with self.assertRaises(ValueError):
                extract(bad)

        for ssrf in [
            "http://127.0.0.1/",
            "http://localhost/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.5/",
            "http://192.168.1.1/",
            "http://[::1]/",
        ]:
            with self.assertRaises(ValueError):
                analyze_url(ssrf, allow_live_checks=True)

        # DNS rebinding simulation: public-looking domain resolving to private IP
        with patch("analysisapp.security.socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]):
            with self.assertRaises(ValueError):
                analyze_url("https://rebind-test.example.org/", allow_live_checks=True)

    def test_http_badssl_and_tls_errors_without_fake_100(self):
        # HTTP connection must warn prominently even if ML score is low, and never fabricate 100%
        with patch("analysisapp.security.resolve_public_ips", return_value=(["104.154.89.105"], None)), \
             patch("analysisapp.security._check_rdap", return_value={"checked": False, "status": "skipped", "summary": "Skipped"}):
            rep_http = analyze_url("http://http.badssl.com/", allow_live_checks=True)
            self.assertEqual(rep_http["connection_security"]["status"], "insecure")
            self.assertLess(rep_http["ml_probability"], 100)
            self.assertIn(rep_http["verdict_code"], ("warning", "high_risk"))
            self.assertTrue(any("HTTP" in i for i in rep_http["indicators"]))

        # Expired, self-signed, hostname mismatch SSL checks
        for err_msg, expected_status in [
            ("certificate has expired", "expired"),
            ("self-signed certificate in certificate chain", "self_signed"),
            ("Hostname mismatch, certificate is not valid for 'wrong.host.badssl.com'", "mismatch"),
        ]:
            with patch("analysisapp.security.resolve_public_ips", return_value=(["104.154.89.105"], None)), \
                 patch("analysisapp.security._check_rdap", return_value={"checked": False, "status": "skipped", "summary": "Skipped"}), \
                 patch("analysisapp.security.socket.create_connection", side_effect=ssl.SSLCertVerificationError(err_msg)):
                rep = analyze_url("https://badssl.example.com/", allow_live_checks=True)
                self.assertEqual(rep["ssl_status"]["status"], expected_status)
                self.assertIn(rep["verdict_code"], ("warning", "high_risk"))

    def test_lookalike_fixture_and_offline_samples(self):
        rep = analyze_url("http://paypa1-secure-login.example.com/verify", allow_live_checks=False)
        self.assertTrue(rep["domain_reputation"]["lookalike_detected"])
        self.assertTrue(any("paypal" in i.lower() for i in rep["indicators"]))
        self.assertGreaterEqual(len(rep["uncompleted_checks"]), 2)
        self.assertEqual(rep["threat_intel"]["status"], "not_configured")

        # Offline evaluation check on real PhiUSIIL samples
        sample_phish = next(r for r in load_records() if r["is_phishing"] == 1)
        pred = predict(extract(sample_phish["url"]))
        self.assertTrue(0 <= pred["score"] <= 100)

    def test_pages_demo_history_isolation_and_reports(self):
        c1 = Client()
        c2 = Client()
        self.assertEqual(c1.get(reverse("health")).json()["status"], "ok")
        self.assertEqual(c1.get(reverse("dataset")).status_code, 200)
        self.assertEqual(c1.get(reverse("methodology")).status_code, 200)
        self.assertEqual(c1.get(reverse("api_models")).status_code, 200)

        with patch("analysisapp.views.analyze_url", return_value=analyze_url("http://paypa1-login.example.com/auth", allow_live_checks=False)):
            resp = c1.post(reverse("home"), {"url": "http://paypa1-login.example.com/auth"})
            self.assertEqual(resp.status_code, 200)
            # Non-clickable URL rendering check
            self.assertContains(resp, '<code class="nonclickable-url">http://paypa1-login.example.com/auth</code>')
            self.assertNotContains(resp, 'href="http://paypa1-login.example.com/auth"')

        rec = ScanRecord.objects.first()
        self.assertIsNotNone(rec)
        # c1 can download PDF & CSV; c2 is isolated and gets 404 on c1's scan PDF
        pdf_resp = c1.get(reverse("scan_pdf", args=[rec.id]))
        self.assertEqual(pdf_resp.status_code, 200)
        self.assertTrue(pdf_resp.content.startswith(b"%PDF-"))
        self.assertEqual(c2.get(reverse("scan_pdf", args=[rec.id])).status_code, 404)

        csv_resp = c1.get(reverse("history_csv"))
        self.assertEqual(csv_resp.status_code, 200)
        self.assertIn(b"paypa1-login.example.com", csv_resp.content)

        # JSON API analyze endpoint
        api_resp = c1.post(
            reverse("api_analyze"),
            data=json.dumps({"url": "https://example.org", "live_checks": False}),
            content_type="application/json",
        )
        self.assertEqual(api_resp.status_code, 200)
        self.assertIn("verdict", api_resp.json())
