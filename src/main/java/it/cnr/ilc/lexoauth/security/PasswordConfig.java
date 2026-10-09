package it.cnr.ilc.lexoauth.security;

import org.springframework.context.annotation.*;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

@Configuration
public class PasswordConfig {
    @Bean PasswordEncoder passwordEncoder() {
        return new Argon2PasswordEncoder(16,32,1,19*1024,2);
    }
}
