# Failure Disclosure (DLP)

Failed jobs can carry internal data in the exception message or backtrace
(internal host names, diagnostic markers, tokens). At the same time the
retry mechanism must keep the original job parameters (`args`) so a retry
can re-run the job with the complete payload.

Sidekiq's disclosure layer separates the **purpose** of the same failure
event:

- **Retry / dead payloads keep full `args`.** The job hash stored in the
  `retry` and `dead` sorted sets is never rewritten in its `args`; the retry
  machinery and manual re-enqueue paths read the complete parameters.
- **Public failure fields use one disclosure decision.** The
  `error_message` and `error_backtrace` persisted on retry/dead records are
  rendered through `Sidekiq::Disclosure::Policy#redact`, the same policy
  used by `Sidekiq::JobRecord#error_message` / `#error_backtrace` (the Data
  API and Web UI reads), the built-in error handler report (including the
  rendered context) and the fallback output when an error handler itself
  raises.
- **Approved internal observers receive the raw event.** Custom
  `error_handlers` and `death_handlers` still receive the original exception
  object and context, so an approved internal diagnostic sink (error
  service, internal observer) can retain the full marker and backtrace.
- **Public summaries are linked by job id and stage.** Every failure stage
  produces a redacted `Sidekiq::Disclosure::Summary` with the existing
  `jid`, a `stage` (`retry`, `dead`, `discarded` or `death`), `attempt` /
  `retry_count` and a `correlation_key` (`<jid>:<stage>:<retry_count>`). The
  summary is embedded as `public_summary` in the persisted job hash and
  handed to registered `public_summary_handlers` for routine on-call /
  shareable forensic records. Summaries never include job `args`.

## Configuration

```ruby
Sidekiq.configure_server do |config|
  # Extend (or replace) the built-in detectors with deployment markers.
  config.disclosure = Sidekiq::Disclosure::Policy.new(
    patterns: Sidekiq::Disclosure::DEFAULT_PATTERNS + [/ACME-DIAG-[A-Z0-9-]+/]
  )

  # Forward redacted, jid/stage-linked summaries to the on-call / forensic sink.
  config.public_summary_handlers << ->(summary) {
    TicketSystem.create!(
      jid: summary.jid,
      stage: summary.stage,
      attempt: summary.attempt,
      error_class: summary.error_class,
      error_message: summary.error_message
    )
  }

  # Approved internal observer: receives the raw exception and context.
  config.error_handlers << ->(ex, ctx, cfg) {
    InternalDiagnostics.record(Sidekiq::Disclosure::Diagnostic.build(ex, ctx))
  }
end
```

A policy can be disabled or customized per deployment:

```ruby
Sidekiq::Disclosure.policy = Sidekiq::Disclosure::Policy.new(enabled: false)
```

The built-in patterns redact labeled secrets (`token=...`, `api_key: ...`,
`"api_key" => "..."`, passwords, credentials), bearer/basic credentials,
PEM private keys, convention-marked diagnostic tokens
(`INTERNAL-DIAG-MARKER-...`, `SECRET-MARKER-...`) and long hex tokens.
Plain exception text without those shapes passes through unchanged.

## In-memory acceptance scenario

`test/disclosure_dlp_acceptance_test.rb` walks a job from its first failure
through every retry into the dead set using an in-memory Redis double and
the real `Sidekiq::Processor` / `JobRetry` / `Sidekiq::RetrySet` /
`DeadSet` paths. It asserts the background set state, the raw internal
diagnostics seen by an approved observer, the redacted shareable summaries
and processor reports, the integrity of the complete retry arguments, and
includes a normal exception without sensitive fields.

```sh
.feedback/bundle-env exec ruby -Ilib -Itest test/disclosure_dlp_acceptance_test.rb --verbose
```
