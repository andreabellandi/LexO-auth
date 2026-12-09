ALTER TABLE resource_catalog
    DROP CONSTRAINT resource_catalog_kind_check,
    ADD CONSTRAINT resource_catalog_kind_check
        CHECK (kind IN ('LEXICON', 'DICTIONARY', 'TEXT', 'CORPUS', 'WORDNET'));

ALTER TABLE resource_sync_items
    DROP CONSTRAINT resource_sync_items_kind_check,
    ADD CONSTRAINT resource_sync_items_kind_check
        CHECK (kind IN ('LEXICON', 'DICTIONARY', 'TEXT', 'CORPUS', 'WORDNET'));
