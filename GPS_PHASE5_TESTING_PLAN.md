# Phase 5: Testing & Deployment Plan

## Overview

Phase 5 covers testing GPS coordinate integration across iOS, Android, and web, plus production deployment.

## Testing Phases

### Phase 5A: Backend Testing (Local) ✅

**Completed in Phase 3:**
- ✅ 12 GPS validator unit tests (passing)
- ✅ Integration tests with draw_export_verify (passing)
- ✅ Coordinate formatting tests (passing)

**Verification:**
```bash
cd /home/user/Tradedeck-api
python -m pytest tests/test_gps_validator.py -v  # 12/12 passing
```

### Phase 5B: iOS Simulator Testing (Requires Owner Setup)

**Prerequisites:**
- Xcode installed on macOS
- iOS Simulator running
- Shield app built for simulator
- TestFlight internal testing setup (owner-only)

**Test Procedure:**
1. Build Shield app for iOS simulator
2. Launch iOS Simulator with device location enabled
3. Capture GPS coordinate from known location (e.g., Salt Lake City)
4. Export Shield evidence from app
5. Upload to TradeDeck draw
6. Verify:
   - GPS coordinates stored correctly
   - Display formatted as "40.7588°N, 73.9857°W (±15m)"
   - Accuracy shown correctly
   - Custody log created

**Edge Cases:**
- Test at Utah boundaries (37°N, 42°N, 109°W, 114.5°W)
- Test with different accuracy levels (5m, 15m, 100m)
- Test without GPS (should handle gracefully)
- Test with simulated location (should reject with clear error)

### Phase 5C: Android Simulator Testing (Requires Owner Setup)

**Prerequisites:**
- Android Studio / Emulator installed
- Android Emulator running with GPS mock enabled
- Shield app built for Android
- Google Play internal testing setup (owner-only)

**Test Procedure:**
Same as iOS, plus:
1. Use Android Emulator's location mocking
2. Test various GPS providers (precise, coarse)
3. Verify rejection of Android mock locations
4. Test on actual device if available

**Edge Cases:**
- Test accuracy degradation over time
- Test GPS timeout (10s maximum per Phase 2)
- Test multiple rapid photo captures

### Phase 5D: Frontend Testing (Local)

**Browser Testing:**
1. Load draw review page
2. Verify GPS display shows formatted coordinates
3. Check styling/layout on mobile viewport
4. Verify display on both pass/fail photos
5. Test without GPS coordinates (should not display)

**Manual Test:**
```javascript
// In browser console during photo review:
document.querySelectorAll('.shield-gps').forEach(el => console.log(el.textContent));
// Should show: "GPS: 40.7588°N, 73.9857°W (±15m)"
```

### Phase 5E: End-to-End Integration Testing

**Full Flow:**
1. Homeowner posts job with GPS requirement annotation
2. Contractor captures Shield evidence with GPS
3. Upload evidence to draw milestone
4. Homeowner reviews draw:
   - Sees GPS coordinates
   - Can verify location matches job site
5. Approve draw → funds held in escrow
6. Contractor releases milestone
7. Verify custody chain log complete

**Verification Checklist:**
- [ ] GPS coordinates displayed correctly
- [ ] Accuracy shown in metadata
- [ ] Custody log entries created for access
- [ ] Simulated locations rejected
- [ ] Out-of-bounds locations rejected
- [ ] Database constraints enforced
- [ ] No float precision loss in coordinates
- [ ] ECDSA signature verification still works

## Deployment Steps

### Step 1: Code Review & Merge (Owner Decision)

**Current Status:**
- Backend PR #56: Ready for review
- Frontend PR #118: Ready for review

**Owner Actions:**
- [ ] Review PRs
- [ ] Request changes if needed
- [ ] Approve and merge to main

### Step 2: Backend Deployment (Owner-Only)

**Environment:** Render (tradedeck-api.onrender.com)

**Steps:**
1. Merge PR #56 to main
2. Wait for auto-deploy
3. Verify health check: `GET https://tradedeck-api.onrender.com/health`
4. Verify GPS validation works:
```bash
curl -X GET https://tradedeck-api.onrender.com/api/health \
  -H "Authorization: Bearer <test-token>"
```

**Verification:**
- [ ] API responds
- [ ] GPS coordinate validation working
- [ ] Custody log table accessible

### Step 3: Frontend Deployment (Owner-Only)

**Environment:** Netlify (tradedeckapp.com)

**Steps:**
1. Merge PR #118 to main
2. Wait for auto-deploy
3. Verify site loads
4. Check draw review page shows GPS

**Verification:**
- [ ] Site deploys successfully
- [ ] GPS displays in photo metadata
- [ ] Styling correct on mobile

### Step 4: TestFlight Beta (Owner-Only)

**iOS:**
1. Build Shield app with new GPS code (Phase 2)
2. Upload to TestFlight
3. Invite testers
4. Test on physical iPhone:
   - GPS capture works
   - Export validates coordinates
   - Upload to draw succeeds

### Step 5: Google Play Beta (Owner-Only)

**Android:**
1. Build Shield app with new GPS code
2. Upload to Play Console internal testing
3. Test on physical Android device
4. Verify same GPS flow works

### Step 6: Production Release (Owner Decision)

**Timing:** After successful TestFlight/Play beta testing

**Steps:**
1. Promote TestFlight build to App Store
2. Promote Play Console internal build to production
3. Monitor error logs for GPS validation issues
4. Verify no customer support escalations

## Rollback Plan

**If GPS Issues Found:**

1. **Backend:** Revert to previous commit via Render dashboard
2. **Frontend:** Revert to previous commit (auto-deploy)
3. **Apps:** Pull previous version from TestFlight/Play Store

**Data Preservation:**
- GPS coordinates already stored in draw_photos
- Custody log immutable (no deletion)
- No data loss on rollback

## Success Criteria

✅ **Phase 5 Complete When:**
- All simulator tests passing
- End-to-end flow verified
- GPS displays correctly in UI
- Custody chain logged properly
- No validation errors in logs
- No float precision issues
- Simulated locations properly rejected

## Owner Decisions Required

The following require owner approval/execution:

1. ✋ **Code review & merge** of PRs
2. ✋ **Backend deployment** to Render
3. ✋ **Frontend deployment** to Netlify
4. ✋ **TestFlight build creation** and beta testing
5. ✋ **Google Play build creation** and beta testing
6. ✋ **App Store submission** (iOS)
7. ✋ **Google Play release** (Android)
8. ✋ **Production announcement** (if applicable)

## Timeline

- **Phase 5A:** ✅ Completed (backend tests)
- **Phase 5B:** Pending owner (iOS simulator)
- **Phase 5C:** Pending owner (Android simulator)
- **Phase 5D:** Ready (browser testing)
- **Phase 5E:** Pending phases B & C (end-to-end)
- **Deployment:** Pending owner approval

## References

- Utah Code § 19-5-108.3: Authenticated GPS requirement
- Phase 1: GPS schema definition
- Phase 2: Capacitor Geolocation integration  
- Phase 3: Server-side validation & custody chain
- Phase 4: UI display of GPS coordinates

---

**Status:** Ready for Phase 5B (iOS simulator testing) pending owner setup.
