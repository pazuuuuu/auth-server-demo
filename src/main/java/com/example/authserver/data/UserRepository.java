package com.example.authserver.data;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface UserRepository extends JpaRepository<User, String> {

    /** 内部 ID（変わらない。docs/harness.md §7.14）で探す。findById は利用者名（主キー）で探す */
    Optional<User> findByUserId(String userId);

    /** 登録の画面から作った利用者の数（全体の上限＝docs/deploy.md §10） */
    long countBySignedUpAtIsNotNull();
}
