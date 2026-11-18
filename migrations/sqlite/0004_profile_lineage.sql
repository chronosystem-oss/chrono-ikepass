-- M4: a renewed device keeps the profile identity of the device it replaces (design §2.9,
-- §7.2). NULL = the device's own id (the first of a chain). Copied on rotation rather than
-- followed through replaces_device_id, which retention clears when the old row is deleted.
ALTER TABLE devices ADD COLUMN profile_id BLOB CHECK (profile_id IS NULL OR length(profile_id) = 16);
