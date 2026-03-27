-- init-multi-db.sql
-- PostgreSQL initialization script for docker-compose.
-- Creates multiple databases for the identity platform services.
-- The default 'identity' database is created by POSTGRES_DB env var.

-- Create database for OpenFGA authorization service
SELECT 'CREATE DATABASE openfga'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'openfga')\gexec

-- Create database for Keycloak identity provider
SELECT 'CREATE DATABASE keycloak'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'keycloak')\gexec

-- Create database for SPIRE server
SELECT 'CREATE DATABASE spire'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'spire')\gexec

-- Create roles for each service
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'openfga') THEN
        CREATE ROLE openfga WITH LOGIN PASSWORD 'openfga-secret';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'keycloak') THEN
        CREATE ROLE keycloak WITH LOGIN PASSWORD 'keycloak-secret';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'spire') THEN
        CREATE ROLE spire WITH LOGIN PASSWORD 'spire-secret';
    END IF;
END
$$;

-- Grant privileges
GRANT ALL PRIVILEGES ON DATABASE openfga TO openfga;
GRANT ALL PRIVILEGES ON DATABASE keycloak TO keycloak;
GRANT ALL PRIVILEGES ON DATABASE spire TO spire;
GRANT ALL PRIVILEGES ON DATABASE identity TO identity;
