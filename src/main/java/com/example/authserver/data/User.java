package com.example.authserver.data;

import jakarta.persistence.Entity;
import jakarta.persistence.Column;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

import java.time.Instant;
import java.util.Collection;
import java.util.Collections;
import java.util.UUID;

@Entity
@Table(name = "users")
public class User implements UserDetails {

    @Id
    private String username;
    /** 変わらない内部 ID（ランダムな UUID）。sub になる（docs/harness.md §7.14）。作った後は変えない */
    @Column(name = "id", nullable = false, unique = true, updatable = false, length = 36)
    private String userId;
    private String password;
    private boolean enabled = true;
    /** 登録の画面から作った日時。ほかの経路で作った利用者は null（自動で消すのは、これがある利用者だけ＝docs/deploy.md §10） */
    @Column(name = "signed_up_at", updatable = false)
    private Instant signedUpAt;

    public User() {
    }

    /** 新しい利用者を作る（内部 ID も新しく作る）。既にいる利用者名で作って save しない：DB の ID は変わらないが、返り値は DB に無い ID を持つ */
    public User(String username, String password, boolean enabled) {
        this.username = username;
        this.userId = UUID.randomUUID().toString();
        this.password = password;
        this.enabled = enabled;
    }

    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        return Collections.singletonList(new SimpleGrantedAuthority("ROLE_USER"));
    }

    @Override
    public String getPassword() {
        return password;
    }

    @Override
    public String getUsername() {
        return username;
    }

    @Override
    public boolean isAccountNonExpired() {
        return true;
    }

    @Override
    public boolean isAccountNonLocked() {
        return true;
    }

    @Override
    public boolean isCredentialsNonExpired() {
        return true;
    }

    @Override
    public boolean isEnabled() {
        return enabled;
    }

    public Instant getSignedUpAt() {
        return signedUpAt;
    }

    public String getUserId() {
        return userId;
    }

    public void setUsername(String username) {
        this.username = username;
    }

    public void setPassword(String password) {
        this.password = password;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }
}
