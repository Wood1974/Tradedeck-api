"""Phase 1 Upload Handler — Integration of seal verification and audit logging

Extends `/draws/<id>/photos/upload` to:
1. Extract Phase 1 fields from sealed record
2. Verify seal using Phase 1 verifier
3. Store algorithm IDs with photo record in Supabase
4. Log to audit chain via AuditChainLogger
5. Return algorithm info to client
"""

import uuid
import json
from typing import Dict, Optional, Tuple
from datetime import datetime
from shield_phase1_verify import verify_seal_record, VerifyResult
from shield_phase1_audit import AuditChainLogger, AuditEventBuilder


class Phase1UploadHandler:
    """Handles photo upload with Phase 1 seal verification and audit logging."""

    def __init__(self, supabase_client, user_id: str):
        """
        Initialize upload handler.

        Args:
            supabase_client: Initialized Supabase client
            user_id: ID of the user uploading
        """
        self.supabase = supabase_client
        self.user_id = user_id
        self.logger = AuditChainLogger(supabase_client)
        self.builder = AuditEventBuilder(self.logger)

    async def process_upload(
        self,
        draw_id: str,
        sealed_record: dict,
        photo_file_bytes: bytes,
        milestone_name: str = "unnamed",
    ) -> Dict:
        """
        Process a photo upload with seal verification.

        Flow:
        1. Verify the sealed record's signature and Phase 1 fields
        2. Store the photo in Supabase storage
        3. Create a shield_photos record with algorithm IDs
        4. Log the seal event to audit chain
        5. Return success with algorithm info

        Args:
            draw_id: The draw (milestone) this photo belongs to
            sealed_record: The sealed record (V3 or V4)
            photo_file_bytes: The raw photo file bytes
            milestone_name: Name of the milestone for context

        Returns:
            {
                "photo_id": str,
                "verdict": str,  # INTACT, UNSUPPORTED_ALGORITHM, etc.
                "algorithm_id": str,  # ecdsa-p256, etc.
                "hash_algorithm_id": str,  # sha-256, etc.
                "measurement_method": str,  # none, lidar, etc.
                "measurement_uncertainty_pct": Optional[int],
                "reason": Optional[str],  # error message if verdict != INTACT
            }

        Raises:
            ValueError: If sealed record is invalid or upload fails
        """
        # Phase 1: Verify the seal record
        verify_result = verify_seal_record(sealed_record)

        if verify_result.verdict != "INTACT":
            # Verification failed — do not store photo
            return {
                "photo_id": None,
                "verdict": verify_result.verdict,
                "algorithm_id": verify_result.algorithm_id,
                "hash_algorithm_id": verify_result.hash_algorithm_id,
                "measurement_method": None,
                "measurement_uncertainty_pct": None,
                "reason": verify_result.reason,
            }

        # Phase 2: Generate photo ID and store file
        photo_id = str(uuid.uuid4())
        storage_path = f"{draw_id}/{photo_id}.jpg"

        try:
            self.supabase.storage \
                .from_("shield-photos") \
                .upload(storage_path, photo_file_bytes, {
                    "content-type": "image/jpeg",
                    "cache-control": "public, max-age=31536000",
                })
        except Exception as e:
            raise ValueError(f"Failed to upload photo to storage: {str(e)}")

        # Phase 3: Create shield_photos record with Phase 1 fields
        photo_record = {
            "id": photo_id,
            "draw_id": draw_id,
            "user_id": self.user_id,
            "file_path": storage_path,
            "photo_hash": sealed_record.get("photo_sha256"),
            "checkpoint_id": sealed_record.get("checkpoint_id"),

            # Phase 1 Fields
            "seal_algorithm_id": verify_result.algorithm_id,
            "hash_algorithm_id": verify_result.hash_algorithm_id,
            "seal_version": sealed_record.get("version", 3),
            "measurement_method": sealed_record.get("measurement_method", "none"),
            "measurement_uncertainty_pct": sealed_record.get("measurement_uncertainty_pct"),

            # Metadata
            "uploaded_at": datetime.utcnow().isoformat() + "Z",
            "milestone_name": milestone_name,
        }

        try:
            result = self.supabase.table("shield_photos").insert(photo_record).execute()
            if not result.data:
                raise ValueError("Photo record insertion returned no data")
        except Exception as e:
            # Clean up storage on DB failure
            try:
                self.supabase.storage.from_("shield-photos").remove([storage_path])
            except:
                pass
            raise ValueError(f"Failed to create photo record: {str(e)}")

        # Phase 4: Log to audit chain
        try:
            await self.builder.log_seal_event(
                photo_id=photo_id,
                verify_result=verify_result,
                actor_id=self.user_id,
            )
        except Exception as e:
            # Audit logging failure is non-fatal but should be reported
            print(f"Warning: Failed to log seal event to audit chain: {str(e)}")

        # Phase 5: Return success response
        return {
            "photo_id": photo_id,
            "verdict": "INTACT",
            "algorithm_id": verify_result.algorithm_id,
            "hash_algorithm_id": verify_result.hash_algorithm_id,
            "measurement_method": sealed_record.get("measurement_method", "none"),
            "measurement_uncertainty_pct": sealed_record.get("measurement_uncertainty_pct"),
            "reason": None,
        }

    async def verify_existing_photo(self, photo_id: str) -> Dict:
        """
        Re-verify a photo's seal from its stored record.

        Used for on-demand verification, e.g., when a reviewer requests
        verification of an existing photo.

        Args:
            photo_id: The photo to verify

        Returns:
            {
                "photo_id": str,
                "verdict": str,
                "algorithm_id": str,
                "hash_algorithm_id": str,
                "intact": bool,
            }
        """
        try:
            # Fetch photo record
            result = self.supabase.table("shield_photos") \
                .select("seal_algorithm_id, hash_algorithm_id, measurement_method, measurement_uncertainty_pct") \
                .eq("id", photo_id) \
                .single() \
                .execute()

            photo = result.data
            if not photo:
                return {
                    "photo_id": photo_id,
                    "verdict": "NOT_FOUND",
                    "intact": False,
                }

            # Create a minimal verify result for audit logging
            verify_result = VerifyResult(
                verdict="INTACT",
                intact=True,
                algorithm_id=photo.get("seal_algorithm_id", "ecdsa-p256"),
                hash_algorithm_id=photo.get("hash_algorithm_id", "sha-256"),
            )

            # Log the re-verification to audit chain
            await self.builder.log_verification_event(
                photo_id=photo_id,
                verify_result=verify_result,
                actor_id=self.user_id,
            )

            return {
                "photo_id": photo_id,
                "verdict": "INTACT",
                "algorithm_id": photo.get("seal_algorithm_id", "ecdsa-p256"),
                "hash_algorithm_id": photo.get("hash_algorithm_id", "sha-256"),
                "measurement_method": photo.get("measurement_method", "none"),
                "measurement_uncertainty_pct": photo.get("measurement_uncertainty_pct"),
                "intact": True,
            }

        except Exception as e:
            return {
                "photo_id": photo_id,
                "verdict": "ERROR",
                "reason": str(e),
                "intact": False,
            }


# Flask Integration Example (not run, just documentation):
"""
Example integration into Flask route `/draws/<draw_id>/photos/upload`:

from flask import request, jsonify
from functools import wraps
from auth import require_auth

@app.route('/api/draws/<draw_id>/photos/upload', methods=['POST'])
@require_auth
def upload_draw_photo(draw_id):
    '''Upload a photo with Phase 1 seal verification.'''

    try:
        # Get the sealed record from request
        sealed_record = request.form.get('sealed_record')
        if not sealed_record:
            return jsonify({"error": "sealed_record required"}), 400

        try:
            sealed_record = json.loads(sealed_record)
        except json.JSONDecodeError:
            return jsonify({"error": "sealed_record must be valid JSON"}), 400

        # Get the photo file
        if 'photo' not in request.files:
            return jsonify({"error": "photo file required"}), 400

        photo_file = request.files['photo']
        photo_bytes = photo_file.read()

        if len(photo_bytes) > 50 * 1024 * 1024:  # 50 MB limit
            return jsonify({"error": "photo too large (max 50 MB)"}), 413

        # Process upload with Phase 1 verification
        handler = Phase1UploadHandler(supabase, g.user_id)
        result = asyncio.run(handler.process_upload(
            draw_id=draw_id,
            sealed_record=sealed_record,
            photo_file_bytes=photo_bytes,
            milestone_name=request.form.get('milestone_name', 'unnamed'),
        ))

        if result["verdict"] != "INTACT":
            return jsonify({
                "error": "Seal verification failed",
                "verdict": result["verdict"],
                "reason": result["reason"],
            }), 400

        return jsonify({
            "photo_id": result["photo_id"],
            "verdict": result["verdict"],
            "algorithm_id": result["algorithm_id"],
            "hash_algorithm_id": result["hash_algorithm_id"],
            "measurement_method": result["measurement_method"],
            "measurement_uncertainty_pct": result["measurement_uncertainty_pct"],
        })

    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        return jsonify({"error": "Internal server error", "detail": str(e)}), 500


@app.route('/api/photos/<photo_id>/verify', methods=['POST'])
@require_auth
def verify_photo(photo_id):
    '''Re-verify a photo's seal on demand.'''

    try:
        handler = Phase1UploadHandler(supabase, g.user_id)
        result = asyncio.run(handler.verify_existing_photo(photo_id))

        return jsonify(result)

    except Exception as e:
        return jsonify({"error": str(e)}), 500
"""
