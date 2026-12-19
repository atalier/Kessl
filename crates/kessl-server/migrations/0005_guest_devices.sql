-- Apps that cannot be connected to (TVs, phones: guests only) are left out of the computers
-- lists the apps show; the web pages still list them, to sign them out.
ALTER TABLE computers ADD COLUMN can_host BOOLEAN NOT NULL DEFAULT true;
ALTER TABLE device_logins ADD COLUMN can_host BOOLEAN NOT NULL DEFAULT true;
