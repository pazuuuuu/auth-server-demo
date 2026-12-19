package com.example.authserver.data;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.support.TransactionTemplate;

/** テストから移し替えをもう一度動かすための入口（InternalUserIdMigration.migrate はパッケージの中だけで見える） */
public final class InternalUserIdMigrationAccess {

    private InternalUserIdMigrationAccess() {
    }

    public static void migrate(JdbcTemplate jdbc, TransactionTemplate transactions) {
        InternalUserIdMigration.migrate(jdbc, transactions);
    }
}
