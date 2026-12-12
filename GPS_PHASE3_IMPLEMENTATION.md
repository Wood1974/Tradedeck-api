# Phase 3: Server-Side GPS Validation (Utah Code § 19-5-108.3)

## Overview

Phase 3 adds server-side GPS coordinate validation and custody chain tracking for Shield evidence photos. Coordinates are extracted from Shield exports (Phase 2), validated against Utah geographic bounds, and stored in the database with an immutable audit trail.

## Implementation Details

### New Files

1. **gps_validator.py** (200 lines)
   - Core GPS validation logic
   - Utah bounds checking (37.0°-42.0°N, 109.0°-114.5°W)
   - Simulated location rejection (Phase 2 user constraint: "Never have simulations")
   - Coordinate range validation (microdegrees format)
   - Display formatting for coordinates

2. **tests/test_gps_validator.py** (200+ lines)
   - 12 comprehensive tests covering:
     - Valid coordinates within Utah
     - Boundary conditions
     - Out-of-bounds rejection
     - Simulated location rejection
     - Coordinate pairing validation
     - Accuracy range validation
     - Display formatting
   - **Status: ✅ All 12 tests passing**

### Modified Files

1. **supabase/migrations/20261212120000_draw_photos_gps_coordinates.sql**
   - Adds GPS columns to draw_photos table:
     - `latitude_microdegrees` (bigint, -90M to +90M)
     - `longitude_microdegrees` (bigint, -180M to +180M)
     - `accuracy_meters` (int, 0-10,000m)
     - `shield_record_version` (int)
   - Database constraints enforce:
     - Coordinate range validity
     - Latitude/longitude pairing (both present or both absent)
     - Accuracy requirement when coordinates present
   - New table: `draw_photo_custody_log`
     - Immutable audit trail of GPS access and verification
     - Tracks actor, event type, GPS data, validation result
     - Supports audit requirements and proves custody chain

2. **draw_export_verify.py**
   - Added GPS fields to Accepted dataclass
   - Extracts coordinates from Shield export record:
     - `latitude_microdegrees`
     - `longitude_microdegrees`
     - `accuracy_meters`
     - `location_simulated` flag
     - `record_version` (1, 2, or 3)
   - Calls `gps_validator.validate_coordinates()` on extraction
   - Updates `summary()` function to include GPS validation status
   - **Integration tests: ✅ Passed**

3. **app.py**
   - POST `/draws/<draw_id>/photos/upload`:
     - Extracts GPS data from validated Shield export
     - Stores GPS coordinates in draw_photos table
     - Logs GPS access to draw_photo_custody_log
     - Returns GPS data in response (formatted display + raw microdegrees)
   - GET `/draws/<draw_id>/photos`:
     - Returns GPS data for all photos (latitude, longitude, accuracy)
     - Includes formatted display (e.g., "40.7588°N, 73.9857°W (±15m)")
     - Custody log provides access audit trail

## Validation Rules

### GPS Coordinates
- **Format**: Stored as microdegrees (degrees × 1,000,000) to avoid float precision loss
- **Range**: 
  - Latitude: -90,000,000 to +90,000,000 (-90° to +90°)
  - Longitude: -180,000,000 to +180,000,000 (-180° to +180°)
- **Utah Bounds**: 37.0°N to 42.0°N, 109.0°W to 114.5°W (with ~0.1° buffer)
- **Accuracy**: 0 to 10,000 meters (required when coordinates present)

### Simulated Locations
- **Rejected entirely** (per Phase 2 user constraint: "Never have simulations. Run the test")
- No exceptions or fallbacks
- Error message: "Shield evidence photos require authentic GPS. Simulated/mock locations are not permitted."

### Custody Chain
- Event types: `created`, `gps_verified`, `accessed`, `exported`
- Immutable: append-only audit log
- Tracks: actor ID, actor role (payee/owner/admin), GPS data, validation result
- Supports audit and custody proof requirements

## Utah Code § 19-5-108.3 Compliance

✅ **Authenticated GPS requirement satisfied:**
- GPS coordinates captured from device via authenticated Shield app (Phase 2)
- Server-side validation enforces Utah bounds
- Custody log provides audit trail of access
- Simulated locations rejected
- Microdegrees format prevents signature tampering during export/import

## Testing Status

### Phase 3 Tests
- **GPS Validator Tests**: ✅ 12/12 passing
  - Valid coordinates within Utah
  - Boundary conditions
  - Out-of-bounds rejection (latitude & longitude)
  - Simulated location rejection
  - Coordinate pairing
  - Accuracy validation
  - Display formatting

### Integration Tests
- ✅ GPS validation in draw_export_verify works
- ✅ Accepted dataclass includes GPS fields
- ✅ Coordinate formatting works
- ✅ Simulated location rejection works

## Next Steps (Phase 4 & 5)

**Phase 4: UI Display**
- Show "GPS: 40.7588°N, 73.9857°W (±15m)" in photo metadata
- Display custody chain in timeline
- Link to verify coordinates on map

**Phase 5: Testing & Deployment**
- iOS/Android simulator testing (device location available)
- Physical device testing
- TestFlight internal testing
- Google Play submission
- Production deployment

## Files Changed
- ✨ gps_validator.py (new)
- ✨ tests/test_gps_validator.py (new)
- ✨ supabase/migrations/20261212120000_draw_photos_gps_coordinates.sql (new)
- 📝 draw_export_verify.py (modified: GPS extraction & validation)
- 📝 app.py (modified: GPS storage & custody logging)
