package com.example.authserver.service;

import org.springframework.security.core.AuthenticationException;

/** 失敗の回数の上限に達したので、パスワードを確かめずに断った（docs/deploy.md §11）。ログインの画面では {@code /login?locked} になる。 */
public class LoginLockedException extends AuthenticationException {

    public LoginLockedException() {
        super("Too many failed sign-in attempts");
    }
}
