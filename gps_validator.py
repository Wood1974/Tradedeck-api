"""GPS coordinate validation for Shield evidence photos (Utah Code § 19-5-108.3).

Validates that coordinates:
  - Are within Utah's approximate geographic bounds
  - Are not simulated/mock locations
  - Have sufficient accuracy metadata
  - Follow the microdegrees format (degrees × 1,000,000)

Coordinates must come from authenticated Shield exports and device GPS.
"""

# Utah bounds (approximate): 37.0°N to 42.0°N, 109.0°W to 114.5°W
# In microdegrees: degrees × 1,000,000
UTAH_LAT_MIN = 37_000_000  # 37.0°N
UTAH_LAT_MAX = 42_000_000  # 42.0°N
UTAH_LNG_MIN = -114_500_000  # -114.5°W
UTAH_LNG_MAX = -109_000_000  # -109.0°W

# Allow some buffer for edge cases
BUFFER_MICRODEGREES = 100_000  # ~0.1° margin


class GpsValidationError(Exception):
    """GPS coordinate validation failed. Message is safe to show to users."""

    def __init__(self, message, is_user_error=True):
        super().__init__(message)
        self.message = message
        self.is_user_error = is_user_error


def validate_coordinates(latitude_microdegrees, longitude_microdegrees, accuracy_meters, location_simulated=False):
    """Validate GPS coordinates from a Shield export.

    Args:
        latitude_microdegrees: int or None. Latitude in microdegrees (degrees × 1,000,000).
        longitude_microdegrees: int or None. Longitude in microdegrees (degrees × 1,000,000).
        accuracy_meters: int or None. GPS accuracy in meters (0-10,000).
        location_simulated: bool. Flag indicating mock/simulated location.

    Returns:
        dict with 'latitude_microdegrees', 'longitude_microdegrees', 'accuracy_meters', 'valid', 'detail'

    Raises:
        GpsValidationError: Coordinates fail validation.
    """
    # Both must be present or both absent
    if (latitude_microdegrees is None) != (longitude_microdegrees is None):
        raise GpsValidationError("Latitude and longitude must both be present or both absent.")

    # If no coordinates, return valid empty result
    if latitude_microdegrees is None and longitude_microdegrees is None:
        return {
            "latitude_microdegrees": None,
            "longitude_microdegrees": None,
            "accuracy_meters": None,
            "valid": True,
            "detail": "No GPS coordinates provided",
        }

    # Reject simulated locations entirely (no exceptions per Phase 2 user constraint)
    if location_simulated:
        raise GpsValidationError(
            "Shield evidence photos require authentic GPS. Simulated/mock locations are not permitted. "
            "Enable device location services and try again."
        )

    # Validate coordinate types
    if not isinstance(latitude_microdegrees, int) or not isinstance(longitude_microdegrees, int):
        raise GpsValidationError("Coordinates must be integers (microdegrees format).", is_user_error=False)

    # Validate coordinate ranges
    if not (-90_000_000 <= latitude_microdegrees <= 90_000_000):
        raise GpsValidationError(f"Latitude out of range: {latitude_microdegrees}.", is_user_error=False)

    if not (-180_000_000 <= longitude_microdegrees <= 180_000_000):
        raise GpsValidationError(f"Longitude out of range: {longitude_microdegrees}.", is_user_error=False)

    # Validate Utah bounds (with buffer)
    if not (UTAH_LAT_MIN - BUFFER_MICRODEGREES <= latitude_microdegrees <= UTAH_LAT_MAX + BUFFER_MICRODEGREES):
        lat_deg = latitude_microdegrees / 1_000_000
        raise GpsValidationError(
            f"GPS location {lat_deg:.4f}°N is outside Utah bounds (37.0°-42.0°N). "
            "Shield evidence photos must be taken in Utah."
        )

    if not (UTAH_LNG_MIN - BUFFER_MICRODEGREES <= longitude_microdegrees <= UTAH_LNG_MAX + BUFFER_MICRODEGREES):
        lng_deg = longitude_microdegrees / 1_000_000
        raise GpsValidationError(
            f"GPS location {lng_deg:.4f}°W is outside Utah bounds (109.0°-114.5°W). "
            "Shield evidence photos must be taken in Utah."
        )

    # Accuracy is required when coordinates are present
    if accuracy_meters is None:
        raise GpsValidationError("GPS accuracy is required when coordinates are provided.")

    if not isinstance(accuracy_meters, int) or not (0 <= accuracy_meters <= 10_000):
        raise GpsValidationError(f"GPS accuracy out of valid range: {accuracy_meters}.", is_user_error=False)

    # Format detail message
    lat_deg = latitude_microdegrees / 1_000_000
    lng_deg = longitude_microdegrees / 1_000_000
    detail = f"Within Utah bounds: {lat_deg:.4f}°N, {lng_deg:.4f}°W (±{accuracy_meters}m)"

    return {
        "latitude_microdegrees": latitude_microdegrees,
        "longitude_microdegrees": longitude_microdegrees,
        "accuracy_meters": accuracy_meters,
        "valid": True,
        "detail": detail,
    }


def format_coordinates(latitude_microdegrees, longitude_microdegrees, accuracy_meters=None):
    """Format coordinates for display (degrees, minutes, seconds format).

    Args:
        latitude_microdegrees: int. Latitude in microdegrees.
        longitude_microdegrees: int. Longitude in microdegrees.
        accuracy_meters: int or None. GPS accuracy in meters.

    Returns:
        str. Human-readable coordinate display like "40.7588°N, 73.9857°W (±15m)"
    """
    if latitude_microdegrees is None or longitude_microdegrees is None:
        return "No GPS data"

    lat_deg = latitude_microdegrees / 1_000_000
    lng_deg = abs(longitude_microdegrees) / 1_000_000  # West is negative

    lat_dir = "N" if latitude_microdegrees >= 0 else "S"
    lng_dir = "W" if longitude_microdegrees < 0 else "E"

    result = f"{lat_deg:.4f}°{lat_dir}, {lng_deg:.4f}°{lng_dir}"

    if accuracy_meters is not None:
        result += f" (±{accuracy_meters}m)"

    return result
