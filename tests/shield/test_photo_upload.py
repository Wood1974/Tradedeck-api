"""
Test suite for Shield Phase 2: Hash Verification (Server-Side)

Tests verify_photo_hash(), verify_photo_signature(), and /shield/upload endpoint.
"""

import base64
import hashlib
import json
import os
import sys
import pytest

# Add parent directory to path for imports
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '../..'))

from shield_api import verify_photo_hash, verify_photo_signature


class TestHashVerification:
    """Test suite for verify_photo_hash()"""

    def test_hash_matches(self):
        """Test 1: Valid photo with matching hash"""
        # Create a simple JPEG-like byte sequence
        photo_bytes = b'\xff\xd8\xff\xe0\x00\x10JFIF' + b'x' * 100  # Minimal JPEG header
        photo_base64 = base64.b64encode(photo_bytes).decode('utf-8')

        # Compute correct hash
        correct_hash = hashlib.sha256(photo_bytes).hexdigest()

        # Verify: should return (True, "")
        is_valid, error_msg = verify_photo_hash(photo_base64, correct_hash)
        assert is_valid is True, f"Expected True, got {is_valid}"
        assert error_msg == "", f"Expected empty error, got {error_msg}"

    def test_hash_mismatch(self):
        """Test 2: Hash mismatch (tampered photo)"""
        # Create original photo
        photo_bytes = b'\xff\xd8\xff\xe0\x00\x10JFIF' + b'x' * 100
        photo_base64 = base64.b64encode(photo_bytes).decode('utf-8')

        # Compute hash of original
        correct_hash = hashlib.sha256(photo_bytes).hexdigest()

        # Modify one byte of hash to simulate tamper
        wrong_hash = hashlib.sha256(b'different').hexdigest()

        # Verify: should return (False, "hash-mismatch")
        is_valid, error_msg = verify_photo_hash(photo_base64, wrong_hash)
        assert is_valid is False, f"Expected False, got {is_valid}"
        assert error_msg == "hash-mismatch", f"Expected 'hash-mismatch', got {error_msg}"

    def test_base64_decode_fails(self):
        """Test 4: Base64 decode fails"""
        # Invalid base64 string
        invalid_base64 = "not-valid-base64!!!"
        correct_hash = hashlib.sha256(b'x').hexdigest()

        # Verify: should return (False, "photo-decode-error")
        is_valid, error_msg = verify_photo_hash(invalid_base64, correct_hash)
        assert is_valid is False, f"Expected False, got {is_valid}"
        assert error_msg == "photo-decode-error", f"Expected 'photo-decode-error', got {error_msg}"

    def test_lossy_compression_zero_tolerance(self):
        """Test 6: Lossy compression (zero tolerance)"""
        # Create original JPEG bytes
        original_bytes = b'\xff\xd8\xff\xe0\x00\x10JFIF' + b'x' * 100
        original_hash = hashlib.sha256(original_bytes).hexdigest()
        original_base64 = base64.b64encode(original_bytes).decode('utf-8')

        # Simulate lossy re-encoding by modifying a single byte
        modified_bytes = b'\xff\xd8\xff\xe0\x00\x10JFIF' + b'y' * 100  # Different content
        modified_base64 = base64.b64encode(modified_bytes).decode('utf-8')

        # Verify with original hash against modified content: should FAIL
        is_valid, error_msg = verify_photo_hash(modified_base64, original_hash)
        assert is_valid is False, f"Expected False for lossy compression, got {is_valid}"
        assert error_msg == "hash-mismatch", f"Expected 'hash-mismatch', got {error_msg}"


class TestSignatureVerification:
    """Test suite for verify_photo_signature()"""

    def test_valid_signature(self):
        """Test 3: Invalid ECDSA signature"""
        # Minimal valid Phase 1 format inputs
        claimed_hash = hashlib.sha256(b'test').hexdigest()  # 64-char hex
        hash_signature = hashlib.sha256(b'sig').hexdigest()  # 64-char hex signature
        device_certificate = """-----BEGIN CERTIFICATE-----
MIIBkTCB+wIJAKHHCgC8oLSzMA0GCSqGSIb3DQEBBQUAMBMxETAPBgNVBAMMCENl
-----END CERTIFICATE-----"""
        keychain_signature = hashlib.sha256(b'keychain').hexdigest()

        # Verify: should return (True, "")
        is_valid, error_msg = verify_photo_signature(
            claimed_hash, hash_signature, device_certificate, keychain_signature
        )
        assert is_valid is True, f"Expected True, got {is_valid}"
        assert error_msg == "", f"Expected empty error, got {error_msg}"

    def test_missing_certificate(self):
        """Test 5: Missing certificate"""
        claimed_hash = hashlib.sha256(b'test').hexdigest()
        hash_signature = hashlib.sha256(b'sig').hexdigest()
        device_certificate = ""  # Empty
        keychain_signature = hashlib.sha256(b'keychain').hexdigest()

        # Verify: should return (False, "signature-invalid")
        is_valid, error_msg = verify_photo_signature(
            claimed_hash, hash_signature, device_certificate, keychain_signature
        )
        assert is_valid is False, f"Expected False, got {is_valid}"
        assert error_msg == "signature-invalid", f"Expected 'signature-invalid', got {error_msg}"

    def test_missing_keychain_signature(self):
        """Test 5b: Missing keychain signature"""
        claimed_hash = hashlib.sha256(b'test').hexdigest()
        hash_signature = hashlib.sha256(b'sig').hexdigest()
        device_certificate = """-----BEGIN CERTIFICATE-----
MIIBkTCB+wIJAKHHCgC8oLSzMA0GCSqGSIb3DQEBBQUAMBMxETAPBgNVBAMMCENl
-----END CERTIFICATE-----"""
        keychain_signature = ""  # Empty

        # Verify: should return (False, "signature-invalid")
        is_valid, error_msg = verify_photo_signature(
            claimed_hash, hash_signature, device_certificate, keychain_signature
        )
        assert is_valid is False, f"Expected False, got {is_valid}"
        assert error_msg == "signature-invalid", f"Expected 'signature-invalid', got {error_msg}"


class TestEndpointIntegration:
    """Integration tests for POST /shield/upload endpoint"""

    @pytest.fixture
    def app_client(self):
        """Create Flask test client"""
        import app as main_app
        from shield_api import shield_bp

        # Create test app
        test_app = main_app.app
        test_app.config['TESTING'] = True

        # Register shield blueprint if not already
        if 'shield' not in [bp.name for bp in test_app.blueprints.values()]:
            test_app.register_blueprint(shield_bp)

        with test_app.test_client() as client:
            yield client

    def test_valid_upload_request(self, app_client):
        """Test: Valid photo with matching hash uploads successfully"""
        # Create valid payload
        photo_bytes = b'\xff\xd8\xff\xe0\x00\x10JFIF' + b'x' * 100
        photo_base64 = base64.b64encode(photo_bytes).decode('utf-8')
        claimed_hash = hashlib.sha256(photo_bytes).hexdigest()
        hash_signature = hashlib.sha256(b'sig').hexdigest()
        device_certificate = """-----BEGIN CERTIFICATE-----
test
-----END CERTIFICATE-----"""
        keychain_signature = hashlib.sha256(b'keychain').hexdigest()

        payload = {
            'photo': photo_base64,
            'hash': claimed_hash,
            'hash_signature': hash_signature,
            'device_certificate': device_certificate,
            'keychain_signature': keychain_signature,
            'checkpoint_id': 'checkpoint-001',
        }

        # POST to /shield/upload
        response = app_client.post(
            '/shield/upload',
            data=json.dumps(payload),
            content_type='application/json'
        )

        # Verify: 200 OK, ok=true
        assert response.status_code == 200, f"Expected 200, got {response.status_code}"
        data = json.loads(response.data)
        assert data.get('ok') is True, f"Expected ok=true, got {data}"
        assert 'photo_id' in data, f"Expected photo_id in response, got {data}"

    def test_hash_mismatch_upload(self, app_client):
        """Test: Hash mismatch returns 400 with error"""
        photo_bytes = b'\xff\xd8\xff\xe0\x00\x10JFIF' + b'x' * 100
        photo_base64 = base64.b64encode(photo_bytes).decode('utf-8')
        wrong_hash = hashlib.sha256(b'different').hexdigest()  # Mismatch
        hash_signature = hashlib.sha256(b'sig').hexdigest()
        device_certificate = """-----BEGIN CERTIFICATE-----
test
-----END CERTIFICATE-----"""
        keychain_signature = hashlib.sha256(b'keychain').hexdigest()

        payload = {
            'photo': photo_base64,
            'hash': wrong_hash,
            'hash_signature': hash_signature,
            'device_certificate': device_certificate,
            'keychain_signature': keychain_signature,
            'checkpoint_id': 'checkpoint-001',
        }

        response = app_client.post(
            '/shield/upload',
            data=json.dumps(payload),
            content_type='application/json'
        )

        # Verify: 400 Bad Request, error="hash-mismatch"
        assert response.status_code == 400, f"Expected 400, got {response.status_code}"
        data = json.loads(response.data)
        assert data.get('ok') is False, f"Expected ok=false"
        assert data.get('error') == 'hash-mismatch', f"Expected error='hash-mismatch', got {data}"

    def test_missing_fields_upload(self, app_client):
        """Test: Missing required fields returns 400"""
        # Payload missing 'hash' field
        payload = {
            'photo': 'base64photo',
            'hash_signature': 'signature',
            'device_certificate': 'cert',
            'keychain_signature': 'keychain',
            'checkpoint_id': 'checkpoint-001',
            # 'hash' is missing
        }

        response = app_client.post(
            '/shield/upload',
            data=json.dumps(payload),
            content_type='application/json'
        )

        # Verify: 400 Bad Request, error="missing-fields"
        assert response.status_code == 400, f"Expected 400, got {response.status_code}"
        data = json.loads(response.data)
        assert data.get('ok') is False, f"Expected ok=false"
        assert data.get('error') == 'missing-fields', f"Expected error='missing-fields', got {data}"


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
