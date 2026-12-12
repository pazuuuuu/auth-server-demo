package com.example.authserver.data;

import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

@Service
public class JpaUserDetailsService implements UserDetailsService {

    private final UserRepository userRepository;

    public JpaUserDetailsService(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    /**
     * DB の利用者を、Spring の {@link org.springframework.security.core.userdetails.User} にして返す。
     * ログインした利用者は認可の保存（oauth2_authorization の JSON）に入るが、そこで読めるのは許可した型だけ。
     * 自前の {@link User}（JPA の entity）のままだと、同意やトークンの交換で読み直せずに失敗する（docs/test-rp.md）。
     * Spring の User はログインの後にパスワードを消すので、保存にパスワードのハッシュも残らない。
     */
    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        User user = userRepository.findById(username)
                .orElseThrow(() -> new UsernameNotFoundException("User not found: " + username));
        return org.springframework.security.core.userdetails.User.withUsername(user.getUsername())
                .password(user.getPassword())
                .authorities(user.getAuthorities())
                .disabled(!user.isEnabled())
                .accountExpired(!user.isAccountNonExpired())
                .accountLocked(!user.isAccountNonLocked())
                .credentialsExpired(!user.isCredentialsNonExpired())
                .build();
    }
}
