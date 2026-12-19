package com.example.authserver.data;

import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;

/**
 * フォームのログインだけが使う。入力された利用者名で探し、名前に内部 ID を入れて返す（docs/harness.md §7.14）。
 * Bean にはしない（UserDetailsService の Bean は ID で探す {@link JpaUserDetailsService} の1つだけ。パスキーのログインがそれを使う）。
 */
public class LoginNameUserDetailsService implements UserDetailsService {

    private final UserRepository userRepository;

    public LoginNameUserDetailsService(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        return userRepository.findById(username).map(JpaUserDetailsService::toUserDetails)
                .orElseThrow(() -> new UsernameNotFoundException("User not found"));
    }
}
