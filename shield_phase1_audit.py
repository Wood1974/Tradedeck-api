"""Phase 1 Audit Chain Logging — Custody Trail in Supabase

Manages append-only audit chain in shield_evidence_audit table.
Each event is immutable and linked to the previous event via hash chain.

Events logged:
- sealed: photo uploaded and seal verified
- verified: verification check performed on demand
- flagged: reviewer flagged the photo for issues
- revoked: seal revoked or invalidated
- reviewed: reviewer signed off on the photo
- exported: photo exported/shared
"""

from dataclasses import asdict
from datetime import datetime
from typing import Optional
from shield_phase1_verify import AuditEvent, VerifyResult


class AuditChainLogger:
    """Handles audit chain operations in Supabase."""

    def __init__(self, supabase_client):
        """
        Initialize audit logger.

        Args:
            supabase_client: Initialized Supabase client
        """
        self.supabase = supabase_client
        self.table_name = "shield_evidence_audit"

    async def log_event(self, event: AuditEvent) -> dict:
        """
        Log an audit event to the chain.

        The event is immutable once written. The hash_chain field links
        this event to the previous one, creating a linear custody trail.

        Args:
            event: The AuditEvent to log

        Returns:
            The inserted row from Supabase

        Raises:
            Exception: If insertion fails (table constraint, permissions, etc.)
        """
        try:
            result = self.supabase.table(self.table_name).insert({
                "photo_id": event.photo_id,
                "event_type": event.event_type,
                "actor_id": event.actor_id,
                "actor_role": event.actor_role,
                "algorithm_id": event.algorithm_id,
                "hash_chain": event.hash_chain,
                "event_data": event.event_data,
                "recorded_at": event.recorded_at,
            }).execute()

            return result.data[0] if result.data else {}
        except Exception as e:
            raise Exception(f"Failed to log audit event: {str(e)}")

    async def get_photo_audit_trail(self, photo_id: str) -> list[dict]:
        """
        Retrieve the complete audit trail for a photo.

        Returns events in chronological order (oldest first).

        Args:
            photo_id: The photo ID to retrieve audit trail for

        Returns:
            List of audit events, in order

        Raises:
            Exception: If query fails
        """
        try:
            result = self.supabase.table(self.table_name) \
                .select("*") \
                .eq("photo_id", photo_id) \
                .order("recorded_at", desc=False) \
                .execute()

            return result.data or []
        except Exception as e:
            raise Exception(f"Failed to retrieve audit trail: {str(e)}")

    async def verify_audit_chain_integrity(self, photo_id: str) -> tuple[bool, Optional[str]]:
        """
        Verify that the audit chain is unbroken (hash chain is valid).

        This ensures no events have been inserted, deleted or modified
        outside of the append-only interface.

        Args:
            photo_id: The photo ID to verify

        Returns:
            (is_valid, error_message)
        """
        try:
            events = await self.get_photo_audit_trail(photo_id)

            if not events:
                return True, None  # Empty chain is valid

            # Verify hash chain continuity
            import hashlib
            import json

            previous_hash = None
            for i, event in enumerate(events):
                # Reconstruct what the hash should be
                event_data = event.get("event_data", {})
                expected_hash = hashlib.sha256(
                    f"{previous_hash or 'genesis'}||{json.dumps(event_data, sort_keys=True, separators=(',', ':'))}".encode()
                ).hexdigest()

                # Check if stored hash matches expected
                stored_hash = event.get("hash_chain")
                if stored_hash != expected_hash:
                    return False, f"Chain broken at event {i}: stored={stored_hash}, expected={expected_hash}"

                previous_hash = stored_hash

            return True, None

        except Exception as e:
            return False, f"Failed to verify chain: {str(e)}"

    async def get_chain_head(self, photo_id: str) -> Optional[str]:
        """
        Get the hash of the last event in the chain (the chain head).

        Used when creating the next event in the chain.

        Args:
            photo_id: The photo ID

        Returns:
            The hash of the last event, or None if no events exist
        """
        try:
            result = self.supabase.table(self.table_name) \
                .select("hash_chain") \
                .eq("photo_id", photo_id) \
                .order("recorded_at", desc=True) \
                .limit(1) \
                .execute()

            if result.data:
                return result.data[0]["hash_chain"]
            return None

        except Exception as e:
            raise Exception(f"Failed to get chain head: {str(e)}")

    async def count_events_by_type(self, photo_id: str) -> dict[str, int]:
        """
        Count events by type for a photo (for auditing/stats).

        Args:
            photo_id: The photo ID

        Returns:
            Dict mapping event_type to count
        """
        try:
            events = await self.get_photo_audit_trail(photo_id)
            counts = {}
            for event in events:
                event_type = event.get("event_type")
                counts[event_type] = counts.get(event_type, 0) + 1
            return counts

        except Exception as e:
            raise Exception(f"Failed to count events: {str(e)}")


class AuditEventBuilder:
    """Helper to build and log audit events in a single operation."""

    def __init__(self, logger: AuditChainLogger):
        self.logger = logger

    async def log_seal_event(
        self,
        photo_id: str,
        verify_result: VerifyResult,
        actor_id: Optional[str] = None,
    ) -> dict:
        """
        Log a "sealed" event when a photo is uploaded and seal verified.
        """
        from shield_phase1_verify import create_audit_event

        previous_hash = await self.logger.get_chain_head(photo_id)
        event = create_audit_event(
            photo_id=photo_id,
            event_type="sealed",
            verify_result=verify_result,
            actor_id=actor_id,
            actor_role="system",
            previous_hash=previous_hash,
        )

        return await self.logger.log_event(event)

    async def log_verification_event(
        self,
        photo_id: str,
        verify_result: VerifyResult,
        actor_id: Optional[str] = None,
    ) -> dict:
        """
        Log a "verified" event when verification check is performed.
        """
        from shield_phase1_verify import create_audit_event

        previous_hash = await self.logger.get_chain_head(photo_id)
        event = create_audit_event(
            photo_id=photo_id,
            event_type="verified",
            verify_result=verify_result,
            actor_id=actor_id,
            actor_role="system",
            previous_hash=previous_hash,
        )

        return await self.logger.log_event(event)

    async def log_reviewed_event(
        self,
        photo_id: str,
        actor_id: str,
        reviewer_notes: Optional[str] = None,
        approval: bool = True,
    ) -> dict:
        """
        Log a "reviewed" event when a reviewer signs off on a photo.
        """
        from shield_phase1_verify import create_audit_event

        verify_result = VerifyResult(
            verdict="INTACT",
            intact=True,
        )

        event_data = {
            "verdict": "REVIEWED",
            "approval": approval,
            "notes": reviewer_notes,
        }

        previous_hash = await self.logger.get_chain_head(photo_id)

        # Build event manually with custom event_data
        import hashlib
        import json
        from shield_phase1_verify import compute_audit_hash

        hash_chain = compute_audit_hash(previous_hash, event_data)

        from shield_phase1_verify import AuditEvent
        event = AuditEvent(
            photo_id=photo_id,
            event_type="reviewed",
            actor_id=actor_id,
            actor_role="reviewer",
            algorithm_id=None,
            hash_chain=hash_chain,
            event_data=event_data,
            recorded_at=datetime.utcnow().isoformat() + "Z",
        )

        return await self.logger.log_event(event)

    async def log_exported_event(
        self,
        photo_id: str,
        actor_id: Optional[str] = None,
        export_format: str = "zip",
    ) -> dict:
        """
        Log an "exported" event when a photo is exported/shared.
        """
        from shield_phase1_verify import AuditEvent, compute_audit_hash

        event_data = {
            "verdict": "EXPORTED",
            "format": export_format,
        }

        previous_hash = await self.logger.get_chain_head(photo_id)
        hash_chain = compute_audit_hash(previous_hash, event_data)

        event = AuditEvent(
            photo_id=photo_id,
            event_type="exported",
            actor_id=actor_id,
            actor_role="system",
            algorithm_id=None,
            hash_chain=hash_chain,
            event_data=event_data,
            recorded_at=datetime.utcnow().isoformat() + "Z",
        )

        return await self.logger.log_event(event)

    async def log_flagged_event(
        self,
        photo_id: str,
        actor_id: str,
        reason: str,
        severity: str = "medium",
    ) -> dict:
        """
        Log a "flagged" event when a reviewer flags the photo for issues.
        """
        from shield_phase1_verify import AuditEvent, compute_audit_hash

        event_data = {
            "verdict": "FLAGGED",
            "reason": reason,
            "severity": severity,
        }

        previous_hash = await self.logger.get_chain_head(photo_id)
        hash_chain = compute_audit_hash(previous_hash, event_data)

        event = AuditEvent(
            photo_id=photo_id,
            event_type="flagged",
            actor_id=actor_id,
            actor_role="reviewer",
            algorithm_id=None,
            hash_chain=hash_chain,
            event_data=event_data,
            recorded_at=datetime.utcnow().isoformat() + "Z",
        )

        return await self.logger.log_event(event)


# Integration example (not run, just documentation):
"""
Example usage in upload handler:

async def upload_photo_with_seal(sealed_record: dict, photo_file: FileStorage):
    # Verify seal
    verify_result = verify_seal_record(sealed_record)
    if verify_result.verdict != "INTACT":
        raise BadRequest(f"Seal verification failed: {verify_result.reason}")

    # Store photo in Supabase
    photo_id = str(uuid.uuid4())
    supabase.table("shield_photos").insert({
        "id": photo_id,
        "seal_algorithm_id": verify_result.algorithm_id,
        "hash_algorithm_id": verify_result.hash_algorithm_id,
        # ... other fields ...
    }).execute()

    # Log to audit chain
    logger = AuditChainLogger(supabase)
    builder = AuditEventBuilder(logger)

    await builder.log_seal_event(
        photo_id=photo_id,
        verify_result=verify_result,
        actor_id=request.user.id,
    )

    return {"photo_id": photo_id, "verdict": "sealed"}
"""
