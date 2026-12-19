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
     * 内部 ID（{@link User#getUserId()}）で利用者を探す。名前は Spring の決まりで loadUserByUsername だが、受け取るのは ID
     * （docs/harness.md §7.14）。ログインした後の利用者の名前（Authentication#getName）が ID なので、
     * パスキーのログイン（user_entities.name＝ID）とパスワードの入れ直しはこちらを使う。フォームのログインは {@link LoginNameUserDetailsService}。
     */
    @Override
    public UserDetails loadUserByUsername(String userId) throws UsernameNotFoundException {
        return userRepository.findByUserId(userId).map(JpaUserDetailsService::toUserDetails)
                .orElseThrow(() -> new UsernameNotFoundException("User not found"));
    }

    /**
     * DB の利用者を、Spring の {@link org.springframework.security.core.userdetails.User} にして返す。名前には内部 ID を入れる。
     * ログインした利用者は認可の保存（oauth2_authorization の JSON）に入るが、そこで読めるのは許可した型だけ。
     * 自前の {@link User}（JPA の entity）のままだと、同意やトークンの交換で読み直せずに失敗する（docs/test-rp.md）。
     * Spring の User はログインの後にパスワードを消すので、保存にパスワードのハッシュも残らない。
     */
    static UserDetails toUserDetails(User user) {
        return org.springframework.security.core.userdetails.User.withUsername(user.getUserId())
                .password(user.getPassword())
                .authorities(user.getAuthorities())
                .disabled(!user.isEnabled())
                .accountExpired(!user.isAccountNonExpired())
                .accountLocked(!user.isAccountNonLocked())
                .credentialsExpired(!user.isCredentialsNonExpired())
                .build();
    }
}
