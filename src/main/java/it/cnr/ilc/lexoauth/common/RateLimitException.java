package it.cnr.ilc.lexoauth.common;

public final class RateLimitException extends ApiException {
    private final long retryAfterSeconds;
    public RateLimitException(long retryAfterSeconds) {
        super(429,"RATE_LIMITED");
        this.retryAfterSeconds=Math.max(1,retryAfterSeconds);
    }
    public long retryAfterSeconds() { return retryAfterSeconds; }
}
