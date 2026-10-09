package it.cnr.ilc.lexoauth.session;

import java.util.Map;
import org.springframework.web.bind.annotation.*;

@RestController
public class JwksController {
    private final TokenCodec tokens;
    public JwksController(TokenCodec tokens) { this.tokens=tokens; }
    @GetMapping("/.well-known/jwks.json") public Map<String,Object> jwks() { return tokens.jwks(); }
}
