# Vital Dental Care — Security Specification

## 1. Data Invariants
- Patients can submit new appointment requests publicly, but **cannot** read, list, update, or delete any appointment record (protects patient PII: names, phone numbers, symptoms).
- Every newly created appointment must have `status == "pending"`, omit `staffNotes`, pass Bangladesh mobile regex validation, carry a valid `VDC-MMDD-XXXX` reference ID, and use `request.time` for `createdAt` and `updatedAt`.
- Only verified Google accounts matching the bootstrapped clinic owner (`vaitalboy12@gmail.com`) or listed in `/staffRoles/{email}` with `role` in `["admin", "staff"]` can read, list, or update appointments, or manage doctors and fee guide entries.
- Once an appointment reaches a terminal status (`completed` or `cancelled`), only an `admin` can modify or reopen it.
- Only `admin` can manage `/staffRoles` entries or delete appointments/doctors/fee items. The bootstrapped admin entry cannot be deleted via client rules.
- Public list queries on `/doctors` and `/feeItems` must filter `isActive == true`; inactive drafts are visible only to staff.

## 2. Adversarial Payloads ("Dirty Dozen")
1. **Shadow Field on Appointment Create**: Extra key `isVerified: true` → rejected by `hasOnly`.
2. **Pre-Confirmed Status Spoof**: Creating an appointment with `status: "confirmed"` → rejected (`status == 'pending'`).
3. **Internal Staff Note Injection**: Public create including `staffNotes: "VIP"` → rejected by `hasOnly`.
4. **Invalid Mobile Format**: `phone: "12345"` → rejected by Bangladesh mobile regex.
5. **Forged Timestamp on Create**: Client passes old `createdAt` instead of `request.time` → rejected.
6. **Public Appointment List Scrape**: Unauthenticated `list` on `/appointments` → rejected (`isStaff()`).
7. **Non-Staff Authenticated PII Read**: Random signed-in Google user tries `get` on `/appointments/{id}` → rejected (`isStaff()`).
8. **Unverified Email Admin Spoof**: Token has owner email but `email_verified == false` → rejected (`isVerifiedUser()`).
9. **ID Poisoning**: Document ID > 128 chars or containing invalid symbols → rejected (`isValidId()`).
10. **Immutable Field Overwrite**: Staff attempts to change `refId` or `createdAt` on appointment update → rejected.
11. **Terminal State Bypass**: Non-admin staff attempts to modify a `completed` appointment → rejected.
12. **Self-Role Escalation**: Non-admin user attempts to create `/staffRoles/{theirEmail}` with `role: "admin"` → rejected (`isAdmin()`).
