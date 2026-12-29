"""Configuration loaded from environment variables."""
from pydantic import Field, field_validator
from pydantic_settings import BaseSettings

# LAUNCHPAD_RELINK_RUNNER value for installs where no user has an app account
# under their synthetic address when they verify: the verify-gate was on from
# their first login, so the apps never saw them, and any older accounts were
# relinked by an operator before the gate went on. Clicking the verification
# link then completes the user at once instead of holding them in
# pending_relink for a relink that has nothing to move. Wrong for any install
# where users used the apps before the gate: their accounts would be duplicated.
RELINK_SKIP = "skip"


class Settings(BaseSettings):
    # Postgres
    db_host: str = "postgres"
    db_port: int = 5432
    db_name: str = "launchpad"
    db_user: str = "launchpad_api_user"
    # No required-value default. Compose cannot make a required-variable guard
    # conditional (it interpolates every service regardless of profiles), so
    # DB_PASSWORD arrives as an empty string when the feature is off. Validating
    # at import instead would make the module unimportable without a database
    # password, which blocks any test job that does not need one.
    db_password: str = ""

    # SMTP
    smtp_host: str = "mailpit"
    smtp_port: int = 1025
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_use_tls: bool = False
    # Per SMTP operation (connect, STARTTLS, each command), not the whole send.
    # aiosmtplib's own default is 60s.
    smtp_timeout_seconds: float = Field(default=10.0, gt=0)
    from_address: str = "noreply@askii.ai"
    from_name: str = "FOSS Launchpad"

    # Valkey/Redis, backing store for the rate limiter (src/rate_limit.py).
    # Database 11: 2, 5, 6, 7, 8, 9, 10, 12, 13 and 14 are claimed by other
    # services in docker-compose.yml; 11 is free.
    redis_url: str = "redis://valkey:6379/11"

    # Resend is 3/day rather than a rounder number because after the
    # squatting fix it is one of only two things bounding how often an
    # address the caller does not own can be mailed. The other is that
    # /api/email charges a repeat submission of the address the caller
    # already holds to this same resend bucket, rather than to the far
    # larger submit allowance. Raising either raises the harassment
    # budget, so treat both as load-bearing rather than hygiene.
    #
    # The residual: routing only catches *consecutive* submissions of the
    # same address. Alternating between two addresses burns both buckets
    # rather than staying on the larger one -- measured at 4 sends in 6
    # attempts -- so per-account outbound stays capped, but per-victim it
    # is looser than the same-address case. Accepted: the caller is
    # authenticated and the total is bounded. Tightening it would mean
    # per-(account, address) counters.
    rate_limit_submit_per_hour: int = 3
    rate_limit_submit_per_day: int = 10
    rate_limit_resend_per_minute: int = 1
    rate_limit_resend_per_day: int = 3
    # Platform-wide daily ceiling: bounds damage from a compromised account and
    # protects the shared SMTP quota that Plane invites and Outline
    # notifications also draw on.
    rate_limit_global_per_day: int = 500

    # Launchpad-specific
    platform_protocol: str = "https"
    platform_domain: str = "foss.local.dev"
    verification_link_expiry_hours: int = 24

    # Verify-gate (ADR-0018)
    # Compared verbatim against the address mpass-auth-proxy builds, so it must
    # be the same string. mpass .strip()s its copy; mirror that below or a
    # trailing space in DEFAULT_EMAIL_DOMAIN silently breaks REFRESH detection.
    synthetic_email_domain: str = ""
    gate_cache_ttl_seconds: int = 10

    # Which relink mechanism is deployed: "" (none), "manual", "runner" or
    # "skip". The ops override CLI (src/ops_override.py) branches on it and
    # refuses when it is empty -- completing a relink that has not happened is
    # what creates the duplicate app accounts the whole state machine exists to
    # prevent. "skip" completes a user as soon as they verify (see RELINK_SKIP).
    #
    # Named for the environment variable rather than for the concept, and that
    # matters: env_prefix is "" (see Config below), so a field called
    # `relink_runner` would bind RELINK_RUNNER while docker-compose.yml sets
    # LAUNCHPAD_RELINK_RUNNER on the service. It would read empty in the
    # container and the override would refuse every invocation -- which is
    # indistinguishable from the override refusing correctly, so it would be
    # diagnosed as policy rather than as a typo. tests/test_ops_override.py
    # asserts the binding itself for exactly that reason.
    #
    # This is the copy the CONTAINER reads. docker-compose.yml renders the value
    # twice; platform.sh reads the OTHER copy (the top-level
    # x-launchpad-relink-runner extension field) because `docker compose config`
    # omits profiled services. The override runs inside this container, so this
    # is the right source for it.
    launchpad_relink_runner: str = ""

    # One copy for every SMB (src/shared.py). Off: one copy per tenant.
    # PLATFORM_DOMAIN is then the shared portal, with apps at
    # <app>.<smb>.<PLATFORM_DOMAIN>.
    launchpad_shared_mode: bool = False
    # What foss-signin-broker presents to /internal/signin/identity. Same name
    # as the broker's own setting.
    launchpad_broker_token: str = ""

    # Appbox seats (src/seats.py), from Askii's Lago. POST /webhooks/lago exists
    # only while the key is set. The key is Lago's webhook public key, as
    # GET /api/v1/webhooks/json_public_key returns it (base64 of the PEM) or the
    # PEM itself. It is public: verifying needs no Lago credential, and
    # launchpad-api never calls Lago.
    lago_webhook_public_key: str = ""
    # The `iss` Lago puts in each signature (its LAGO_API_URL). Optional; when
    # set, a webhook from any other Lago is refused.
    lago_webhook_issuer: str = ""
    # Only subscriptions to plans whose code starts with this hold a seat.
    seat_plan_code_prefix: str = "appbox_"
    # Where GET /api/seat sends a member to buy or manage their seat: Askii's
    # paywall and subscription pages. Shown by the portal as "Get Appbox" /
    # "Manage". Each is omitted from the response until it is set.
    appbox_get_url: str = ""
    appbox_manage_url: str = ""
    # Seat gate (DISTRI-4199 P3 observe, DISTRI-4201 P6 enforce). The edge gate
    # (/api/authz) consults it only while seats are on (lago_webhook_public_key
    # set):
    #   "off"      -- do nothing (default);
    #   "observe"  -- log would_deny for a signed-in person with no active seat,
    #                 but still let them through. The observation never changes
    #                 the gate's answer and a seat-lookup error is swallowed, so
    #                 turning it on cannot lock anyone out;
    #   "enforce"  -- reserved for P6; the gate will refuse. Not implemented here.
    seat_gate_mode: str = "off"

    @field_validator("launchpad_relink_runner", mode="before")
    @classmethod
    def _strip_relink_runner(cls, v):
        """Trim only. The value is matched exactly and case-sensitively after
        this, matching platform.sh's `_validate_launchpad_switch` -- which reads
        the rendered compose config through `_rendered_value`, and that helper
        strips surrounding quotes and whitespace. Anything looser here (a
        .lower(), an alias for "Manual") would make the two disagree about which
        configurations are valid, and the whole point of the variable is that
        both sides read it the same way."""
        return v.strip() if isinstance(v, str) else v

    @field_validator("synthetic_email_domain", mode="before")
    @classmethod
    def _strip_synthetic_domain(cls, v):
        """Mirror mpass-auth-proxy, which .strip()s its copy of this value.

        The gate compares the email claim verbatim against f"{sid}@{domain}", so
        a trailing space here and not there means REFRESH never matches and a
        verified user is waved through still carrying the synthetic address."""
        return v.strip() if isinstance(v, str) else v

    @field_validator("seat_gate_mode", mode="before")
    @classmethod
    def _normalize_seat_gate_mode(cls, v):
        """Trim and lower-case so SEAT_GATE_MODE="Observe " still matches. An
        unknown value is left as-is and simply never equals a handled mode, so
        the gate treats it as off rather than guessing."""
        return v.strip().lower() if isinstance(v, str) else v

    class Config:
        env_file = ".env"
        env_prefix = ""

    @property
    def db_dsn(self) -> str:
        return f"postgresql://{self.db_user}:{self.db_password}@{self.db_host}:{self.db_port}/{self.db_name}"

    @property
    def verification_url_base(self) -> str:
        return f"{self.platform_protocol}://{self.platform_domain}/api/verify"


settings = Settings()

