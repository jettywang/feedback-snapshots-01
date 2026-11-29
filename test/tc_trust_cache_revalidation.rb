require_relative 'tc_key_cache_identity'

# A trust decision may only consume cached DNS material while three independent
# checks still hold:
#
#   1. the answer's own TTL has not elapsed (Cache::CacheData#expiration);
#   2. the authentication scope admitted to the cache still describes the
#      current validation policy, trust anchors and resolver route
#      (Dnsruby::Cache.validation_scope); and
#   3. the DNSSEC evidence that authenticated the records has not reached its
#      own deadline (the per-RR @dnsruby_authenticated_expiration).
#
# Every deadline here is an absolute Unix timestamp derived from one fixed,
# injected clock. Reading a cached entry back never manufactures a fresh
# deadline: the wire snapshot keeps the original receipt time and authenticated
# bound, so advancing the clock simply ages the entry instead of renewing it.
class TrustCacheRevalidationTest < Minitest::Test
  NAME = 'revalidation.trust.invalid.'.freeze
  ANSWER_TTL = 10
  # The RRSIG lifetime is deliberately shorter than the answer TTL, so the
  # authenticated proof deadline, not the record TTL, retires the entry.
  SIGNATURE_LIFETIME = 7

  def setup
    @now = Time.utc(2026, 11, 30, 12)
    @clock = @now
    @private_key = OpenSSL::PKey::EC.new(KeyCacheIdentityTest::PRIVATE_KEYS.first)
    @dnskey = build_dnskey
  end

  def test_answer_ttl_bound_retires_an_unsigned_cached_response_at_its_exact_deadline
    cache = Dnsruby::Cache.new
    with_fixed_clock do
      response = unsigned_response(ANSWER_TTL)
      advance(0) { cache.add(response) }

      advance(ANSWER_TTL - 1) do
        found = cache.find(NAME, 'A')
        refute_nil(found, 'a cached answer stays visible inside its TTL window')
        assert(found.cached)
        assert_equal(1, found.answer.first.ttl)
        assert_nil(found.answer.first.instance_variable_get(:@dnsruby_authenticated_expiration))
      end

      advance(ANSWER_TTL) do
        assert_nil(cache.find(NAME, 'A'), 'the answer is re-confirmed once its TTL elapses')
        assert_equal(0, cache.length, 'an expired lookup evicts the stale entry')
      end
    end
  end

  def test_authenticated_deadline_retires_a_signed_response_before_its_answer_ttl
    cache = Dnsruby::Cache.new(preserve_security: true)
    with_fixed_clock do
      response = verified_response
      assert_equal(Dnsruby::Message::SecurityLevel::SECURE, response.security_level)
      authenticated_expiration = @now.to_i + SIGNATURE_LIFETIME
      response.answer.each do |rr|
        assert_equal(authenticated_expiration,
          rr.instance_variable_get(:@dnsruby_authenticated_expiration))
      end
      advance(0) { cache.add(response) }

      advance(SIGNATURE_LIFETIME - 1) do
        found = cache.find(NAME, 'A')
        refute_nil(found)
        assert(found.cached)
        # The retained SECURE level and the absolute proof deadline travel with
        # the wire snapshot, so a normal cache hit can keep trusting this answer.
        assert_equal(Dnsruby::Message::SecurityLevel::SECURE, found.security_level)
        assert_equal(1, found.answer.first.ttl)
        assert_equal(authenticated_expiration,
          found.answer.first.instance_variable_get(:@dnsruby_authenticated_expiration))
        assert(new_verifier.verify(found), 'cached evidence still verifies inside its proof window')
      end

      advance(SIGNATURE_LIFETIME) do
        # The record TTL would run to t=10, but the signature evidence expires
        # at t=7, so the entry is already gone and must be re-resolved/re-proven.
        assert_nil(cache.find(NAME, 'A'))
        assert_equal(0, cache.length)
        # The cache retires on the absolute authenticated deadline recorded at
        # verification time, not on RRSIG serial arithmetic: SerialTime resolves
        # the 32-bit expiry against the current clock, so the same wire bytes
        # would otherwise look freshly signed again. The deadline itself is the
        # evidence that re-confirmation is mandatory here.
        assert(authenticated_expiration <= Time.now.to_i)
      end
    end
  end

  def test_learned_trust_material_is_evicted_at_the_same_absolute_proof_deadline
    key_cache = Dnsruby::KeyCache.new
    authenticated_expiration = @now.to_i + SIGNATURE_LIFETIME
    with_fixed_clock do
      advance(0) { key_cache.add_key_with_expiration(@dnskey, authenticated_expiration) }

      advance(SIGNATURE_LIFETIME - 1) do
        assert_equal(1, key_cache.keys_for_name(Dnsruby::Name.create(NAME)).length,
          'a learned key keeps authenticating inside the proven window')
      end

      advance(SIGNATURE_LIFETIME) do
        assert_empty(key_cache.keys_for_name(Dnsruby::Name.create(NAME)),
          'the learned key vanishes at the absolute deadline, forcing re-confirmation')
      end
    end
  end

  def test_a_scope_change_hides_a_still_fresh_entry_without_waiting_for_either_ttl
    cache = Dnsruby::Cache.new(preserve_security: true)
    admitted_scope = [:validation_policy, 1]
    changed_scope = [:validation_policy, 2]
    with_fixed_clock do
      advance(0) { cache.add(verified_response, scope: admitted_scope) }

      advance(1) do
        refute_nil(cache.find(NAME, 'A', Dnsruby::Classes::IN, scope: admitted_scope))
        # Neither the answer TTL (10s) nor the proof deadline (7s) has elapsed,
        # yet the answer must not serve a trust decision taken under a different
        # authentication scope.
        assert_nil(cache.find(NAME, 'A', Dnsruby::Classes::IN, scope: changed_scope))
        assert_equal(1, cache.length, 'the rejected lookup leaves the scoped entry untouched')
      end
    end
  end

  def test_the_live_validation_scope_changes_when_validation_policy_changes
    original_policy = Dnsruby::Dnssec.validation_policy
    baseline = Dnsruby::Cache.validation_scope
    Dnsruby::Dnssec.validation_policy =
      original_policy == Dnsruby::Dnssec::ValidationPolicy::ALWAYS_ROOT_ONLY ?
        Dnsruby::Dnssec::ValidationPolicy::LOCAL_ANCHORS_THEN_ROOT :
        Dnsruby::Dnssec::ValidationPolicy::ALWAYS_ROOT_ONLY
    refute_equal(baseline, Dnsruby::Cache.validation_scope,
      'a policy change must invalidate answers admitted under the old policy')
  ensure
    Dnsruby::Dnssec.validation_policy = original_policy
  end

  def test_resolution_generation_invalidation_changes_the_validation_scope
    baseline = Dnsruby::Cache.validation_scope
    Dnsruby::Cache.invalidate_resolutions
    refute_equal(baseline, Dnsruby::Cache.validation_scope,
      'anchor/key invalidation bumps the resolution generation in the scope')
  end

  def test_reinserting_a_cached_message_keeps_the_original_authenticated_deadline
    cache = Dnsruby::Cache.new(preserve_security: true)
    authenticated_expiration = @now.to_i + SIGNATURE_LIFETIME
    with_fixed_clock do
      advance(0) { cache.add(verified_response) }

      advance(3) do
        found = cache.find(NAME, 'A')
        refute_nil(found)
        # Decoding refreshes the per-read receipt timestamp for the TTL
        # countdown, but the authenticated proof deadline stays absolute.
        assert_equal(authenticated_expiration,
          found.answer.first.instance_variable_get(:@dnsruby_authenticated_expiration))
        cache.add(found)
      end

      advance(SIGNATURE_LIFETIME - 1) { refute_nil(cache.find(NAME, 'A')) }
      advance(SIGNATURE_LIFETIME) do
        # Re-storage decoded from the old snapshot cannot extend the
        # authenticated lifetime or manufacture a fresh proof window.
        assert_nil(cache.find(NAME, 'A'))
      end
    end
  end

  def test_delayed_storage_ages_from_the_original_receipt_not_the_insertion_wall_clock
    wire = with_fixed_clock { verified_response.encode }
    cache = Dnsruby::Cache.new(preserve_security: true)
    with_fixed_clock do
      response = advance(0) { Dnsruby::Message.decode(wire) }

      advance(4) do
        # The decoded records already carry t=0 receipt/proof timestamps, so
        # adding them four seconds later must not restart either countdown.
        cache.add(response)
        found = cache.find(NAME, 'A')
        refute_nil(found)
        assert_equal(3, found.answer.first.ttl)
      end

      advance(SIGNATURE_LIFETIME) { assert_nil(cache.find(NAME, 'A')) }
    end
  end

  private

  def new_verifier
    Dnsruby::SingleVerifier.new(Dnsruby::SingleVerifier::VerifierType::ANCHOR).tap do |verifier|
      verifier.add_trust_anchor(@dnskey)
    end
  end

  # One outer stub for the whole test: nested Time.stub calls alias the same
  # singleton method and corrupt later reporters, so all time travel happens by
  # reassigning the captured clock variable.
  def with_fixed_clock
    Time.stub(:now, -> { @clock }) { yield }
  end

  def advance(seconds)
    @clock = @now + seconds
    yield
  ensure
    @clock = @now
  end

  def build_dnskey
    bytes = @private_key.public_key.to_octet_string(:uncompressed).byteslice(1, 64)
    Dnsruby::RR.create("#{NAME} 300 IN DNSKEY 257 3 13 #{Base64.strict_encode64(bytes)}")
  end

  def unsigned_response(ttl)
    Dnsruby::Message.new(NAME, 'A').tap do |message|
      message.add_answer(Dnsruby::RR.create("#{NAME} #{ttl} IN A 192.0.2.10"))
    end
  end

  def verified_response
    record = Dnsruby::RR.create("#{NAME} #{ANSWER_TTL} IN A 192.0.2.10")
    signature = Dnsruby::RR.create(name: NAME, type: 'RRSIG', ttl: 300,
      type_covered: record.type, algorithm: 13, labels: record.name.labels.length,
      original_ttl: ANSWER_TTL, expiration: @now.to_i + SIGNATURE_LIFETIME,
      inception: @now.to_i - 60, key_tag: @dnskey.key_tag, signers_name: NAME)
    canonical = record.clone
    canonical.ttl = ANSWER_TTL
    wire = Dnsruby::MessageEncoder.new { |encoder| encoder.put_rr(canonical, true) }.to_s
    der = @private_key.dsa_sign_asn1(
      OpenSSL::Digest::SHA256.digest(signature.sig_data + wire))
    signature.signature = OpenSSL::ASN1.decode(der).value.map do |asn1_integer|
      asn1_integer.value.to_s(2).rjust(32, "\0")
    end.join

    Dnsruby::Message.new(NAME, 'A').tap do |message|
      message.add_answer(record)
      message.add_answer(signature)
      raise 'synthetic response failed DNSSEC verification' unless new_verifier.verify(message)
      message.security_level = Dnsruby::Message::SecurityLevel::SECURE
    end
  end
end
