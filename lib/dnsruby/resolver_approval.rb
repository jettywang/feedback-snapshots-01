require 'dnsruby/name'

module Dnsruby
  #  == Dnsruby::ResolverApproval
  #
  #  Approval rules deciding which configured resolver may receive each
  #  candidate name generated from the search list. Internal services are
  #  often configured with short names, and some search suffixes may only
  #  be handed to a designated resolver (for example a quarantine-zone DNS).
  #
  #  Rules map a name scope to a resolver identity :
  #
  #  * A relative scope (e.g. "quarantine.example") approves the scope itself
  #    and every subdomain of it.
  #  * An absolute scope (e.g. "db.corp.internal.") approves exactly that
  #    fully-qualified name.
  #  * A nil resolver identity denies the matching candidates outright.
  #
  #  When no rules are configured every candidate is approved for the
  #  default resolver, preserving the historical behaviour. Once any rule
  #  exists, candidates not covered by a rule are skipped and the reason
  #  is kept on the Decision.
  #
  #    approval = Dnsruby::ResolverApproval.new(
  #      'corp.internal'      => :default,
  #      'quarantine.example' => :quarantine)
  #    approval.plan(dns.config.generate_candidates('app'), dns.resolvers.keys)
  class ResolverApproval
    DEFAULT_RESOLVER = :default

    #  The routing outcome for a single generated candidate name. After a
    #  query has run, the adopted resolver identity stays on #resolver and
    #  the request result is kept on #response / #error.
    class Decision
      #  The candidate name this decision covers (a Dnsruby::Name)
      attr_reader :candidate
      #  The identity of the resolver the candidate is (or would be) sent to
      attr_reader :resolver
      #  Why the candidate was skipped, when it was not approved
      attr_reader :reason
      #  The response Message and error received for this candidate, if sent
      attr_accessor :response, :error

      def initialize(candidate, resolver, approved, reason = nil) # :nodoc:
        @candidate = candidate
        @resolver = resolver
        @approved = approved
        @reason = reason
        @response = nil
        @error = nil
      end

      #  Was this candidate approved to be sent?
      def approved?
        @approved
      end

      def to_s
        state = approved? ? "-> #{@resolver}" : "skipped (#{@reason})"
        "#{@candidate} #{state}"
      end
    end

    #  The identity queries fall back to when no rules are configured
    attr_reader :default_resolver

    #  Create a ResolverApproval. +rules+ may be nil or a Hash of
    #  scope String => resolver identity (or nil to deny the scope).
    def initialize(rules = nil, default_resolver: DEFAULT_RESOLVER)
      @default_resolver = default_resolver
      @rules = []
      rules&.each { |scope, resolver| add_rule(scope, resolver) }
    end

    #  Are any approval rules configured? When false, every candidate is
    #  approved for the default resolver.
    def enforced?
      !@rules.empty?
    end

    #  Add a rule approving +scope+ for +resolver+. A trailing dot makes
    #  the scope an exact fully-qualified name; otherwise the scope and
    #  its subdomains match. A nil resolver denies the scope.
    def add_rule(scope, resolver)
      name = Name.create(scope)
      @rules << {
        scope:    scope.to_s,
        labels:   name.to_a.map { |label| label.to_s.downcase },
        exact:    scope.to_s.end_with?('.'),
        resolver: resolver
      }
      @rules.sort_by! { |rule| -rule[:labels].length }
      self
    end

    #  Return a Decision for every candidate, in order. +available_resolvers+
    #  optionally lists the identities currently configured; a candidate
    #  approved for a missing resolver is skipped with the reason kept.
    def plan(candidates, available_resolvers = nil)
      candidates.map { |candidate| decide(candidate, available_resolvers) }
    end

    #  Return the Decision for a single candidate name.
    def decide(candidate, available_resolvers = nil)
      candidate = Name.create(candidate)
      return Decision.new(candidate, @default_resolver, true) unless enforced?
      rule = @rules.find { |entry| matches?(entry, candidate) }
      if rule.nil?
        Decision.new(candidate, nil, false, "no approval rule covers #{candidate}")
      elsif rule[:resolver].nil?
        Decision.new(candidate, nil, false, "approval rule for #{rule[:scope]} denies #{candidate}")
      elsif available_resolvers && !available_resolvers.include?(rule[:resolver])
        Decision.new(candidate, rule[:resolver], false,
          "resolver #{rule[:resolver].inspect} approved for #{rule[:scope]} is not configured")
      else
        Decision.new(candidate, rule[:resolver], true)
      end
    end

    private

    def matches?(rule, candidate)
      labels = candidate.to_a.map { |label| label.to_s.downcase }
      scope = rule[:labels]
      return false if labels.length < scope.length
      return false if labels.last(scope.length) != scope
      rule[:exact] ? labels.length == scope.length : true
    end
  end
end
