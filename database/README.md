# PostgreSQL setup

Create a local database and a least-privilege application user. Copy `.env.example` to `.env`, set a strong local password and never commit `.env`. Apply `schema.sql` to the database. The schema stores tenant metadata, alert records, federated round metadata and response history. It is not intended to store raw tenant training datasets.
