package com.example.authserver.data;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface UserRepository extends JpaRepository<User, String> {

    /** 内部 ID（変わらない。docs/harness.md §7.14）で探す。findById は利用者名（主キー）で探す */
    Optional<User> findByUserId(String userId);
}
