-- Administratively declared resource names are a catalog, not grants.
CREATE TABLE IF NOT EXISTS provider_resource_catalog (
    provider_id TEXT NOT NULL REFERENCES providers(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    PRIMARY KEY (provider_id, name)
);
