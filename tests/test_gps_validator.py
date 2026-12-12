"""Tests for GPS coordinate validation (Utah Code § 19-5-108.3)."""

import pytest
from gps_validator import validate_coordinates, format_coordinates, GpsValidationError


class TestValidateCoordinates:
    """Test GPS coordinate validation for Utah bounds."""

    def test_valid_coordinates_within_utah(self):
        """Valid coordinates within Utah bounds should pass."""
        # Salt Lake City: ~40.7°N, -111.8°W
        result = validate_coordinates(
            latitude_microdegrees=40_700_000,
            longitude_microdegrees=-111_800_000,
            accuracy_meters=10
        )
        assert result["valid"] is True
        assert result["latitude_microdegrees"] == 40_700_000
        assert result["accuracy_meters"] == 10

    def test_coordinates_at_utah_boundaries(self):
        """Coordinates at Utah's geographic boundaries should pass."""
        # North boundary (42.0°N)
        result = validate_coordinates(
            latitude_microdegrees=42_000_000,
            longitude_microdegrees=-111_800_000,
            accuracy_meters=5
        )
        assert result["valid"] is True

        # South boundary (37.0°N)
        result = validate_coordinates(
            latitude_microdegrees=37_000_000,
            longitude_microdegrees=-111_800_000,
            accuracy_meters=5
        )
        assert result["valid"] is True

    def test_coordinates_outside_utah_latitude(self):
        """Coordinates outside Utah's latitude range should fail."""
        # Too far north (43.0°N)
        with pytest.raises(GpsValidationError, match="outside Utah bounds"):
            validate_coordinates(
                latitude_microdegrees=43_000_000,
                longitude_microdegrees=-111_800_000,
                accuracy_meters=10
            )

        # Too far south (36.0°N)
        with pytest.raises(GpsValidationError, match="outside Utah bounds"):
            validate_coordinates(
                latitude_microdegrees=36_000_000,
                longitude_microdegrees=-111_800_000,
                accuracy_meters=10
            )

    def test_coordinates_outside_utah_longitude(self):
        """Coordinates outside Utah's longitude range should fail."""
        # Too far east (-108.0°W)
        with pytest.raises(GpsValidationError, match="outside Utah bounds"):
            validate_coordinates(
                latitude_microdegrees=40_700_000,
                longitude_microdegrees=-108_000_000,
                accuracy_meters=10
            )

        # Too far west (-115.0°W)
        with pytest.raises(GpsValidationError, match="outside Utah bounds"):
            validate_coordinates(
                latitude_microdegrees=40_700_000,
                longitude_microdegrees=-115_000_000,
                accuracy_meters=10
            )

    def test_no_coordinates_returns_valid_empty_result(self):
        """Coordinates omitted entirely should return valid empty result."""
        result = validate_coordinates(
            latitude_microdegrees=None,
            longitude_microdegrees=None,
            accuracy_meters=None
        )
        assert result["valid"] is True
        assert result["latitude_microdegrees"] is None
        assert result["longitude_microdegrees"] is None

    def test_simulated_location_rejected(self):
        """Simulated locations must be rejected entirely (Phase 2 constraint)."""
        with pytest.raises(GpsValidationError, match="Simulated/mock locations are not permitted"):
            validate_coordinates(
                latitude_microdegrees=40_700_000,
                longitude_microdegrees=-111_800_000,
                accuracy_meters=10,
                location_simulated=True
            )

    def test_mismatched_coordinates_rejected(self):
        """Latitude without longitude (or vice versa) should fail."""
        with pytest.raises(GpsValidationError, match="both be present or both absent"):
            validate_coordinates(
                latitude_microdegrees=40_700_000,
                longitude_microdegrees=None,
                accuracy_meters=10
            )

        with pytest.raises(GpsValidationError, match="both be present or both absent"):
            validate_coordinates(
                latitude_microdegrees=None,
                longitude_microdegrees=-111_800_000,
                accuracy_meters=10
            )

    def test_missing_accuracy_with_coordinates(self):
        """Accuracy is required when coordinates are present."""
        with pytest.raises(GpsValidationError, match="accuracy is required"):
            validate_coordinates(
                latitude_microdegrees=40_700_000,
                longitude_microdegrees=-111_800_000,
                accuracy_meters=None
            )

    def test_accuracy_range_validation(self):
        """Accuracy must be between 0 and 10,000 meters."""
        # Valid: at boundaries
        result = validate_coordinates(
            latitude_microdegrees=40_700_000,
            longitude_microdegrees=-111_800_000,
            accuracy_meters=0
        )
        assert result["valid"] is True

        result = validate_coordinates(
            latitude_microdegrees=40_700_000,
            longitude_microdegrees=-111_800_000,
            accuracy_meters=10_000
        )
        assert result["valid"] is True

        # Invalid: out of range
        with pytest.raises(GpsValidationError, match="out of valid range"):
            validate_coordinates(
                latitude_microdegrees=40_700_000,
                longitude_microdegrees=-111_800_000,
                accuracy_meters=10_001
            )


class TestFormatCoordinates:
    """Test coordinate display formatting."""

    def test_format_coordinates_with_accuracy(self):
        """Format coordinates with accuracy for display."""
        result = format_coordinates(
            latitude_microdegrees=40_755_000,  # 40.755°N
            longitude_microdegrees=-73_985_000,  # -73.985°W
            accuracy_meters=15
        )
        assert "40.755" in result
        assert "73.985" in result
        assert "±15m" in result
        assert "N" in result
        assert "W" in result

    def test_format_coordinates_no_accuracy(self):
        """Format coordinates without accuracy info."""
        result = format_coordinates(
            latitude_microdegrees=40_755_000,
            longitude_microdegrees=-73_985_000,
            accuracy_meters=None
        )
        assert "40.755" in result
        assert "73.985" in result
        assert "±" not in result

    def test_format_coordinates_missing_returns_placeholder(self):
        """Missing coordinates return placeholder."""
        result = format_coordinates(
            latitude_microdegrees=None,
            longitude_microdegrees=None,
            accuracy_meters=None
        )
        assert "No GPS data" in result
