require_relative 'spec_helper'

class TestResolverApproval < Minitest::Test
  include Dnsruby

  #  Records every message it receives and replies with a fixed rcode.
  class FakeResolver
    attr_reader :received

    def initialize(rcode: Dnsruby::RCode::NOERROR)
      @rcode = rcode
      @received = []
    end

    def send_async(msg, queue, query_id = nil)
      @received << msg
      question = msg.question[0]
      response = Dnsruby::Message.new
      response.header.qr = true
      response.add_question(question.qname, question.qtype, question.qclass)
      response.header.rcode = @rcode
      if @rcode == Dnsruby::RCode::NOERROR
        response.add_answer(Dnsruby::RR.create("#{question.qname.to_s}. 300 IN A 192.0.2.1"))
      end
      queue.push([query_id, response, nil])
      query_id
    end

    def queried_names
      @received.map { |msg| msg.question[0].qname }
    end
  end

  def setup
    Dnsruby::Config.reset
    @default = FakeResolver.new
    @quarantine = FakeResolver.new
  end

  def build_dns(default: @default, quarantine: @quarantine, rules: nil)
    Dnsruby::DNS.new({
      nameserver: ['192.0.2.53'],
      search: ['corp.internal', 'quarantine.example'],
      ndots: 1,
      resolvers: { default: default, quarantine: quarantine }.select { |_id, r| r },
      resolver_approval: rules || {
        'corp.internal' => :default,
        'quarantine.example' => :quarantine,
        'db.corp.internal.' => :quarantine
      }
    })
  end

  def test_short_name_routes_scoped_suffix_to_quarantine_resolver
    nxdomain_default = FakeResolver.new(rcode: Dnsruby::RCode::NXDOMAIN)
    dns = build_dns(default: nxdomain_default)
    reply, reply_name = dns.send_query('app')
    assert_equal(Dnsruby::RCode::NOERROR, reply.rcode.code)
    assert_equal(Dnsruby::Name.create('app.quarantine.example.'), reply_name)
    assert_equal([Dnsruby::Name.create('app.corp.internal.')], nxdomain_default.queried_names)
    assert_equal([Dnsruby::Name.create('app.quarantine.example.')], @quarantine.queried_names)
    plan = dns.last_query_plan
    skipped = plan.reject(&:approved?)
    assert(skipped.any? { |decision| decision.reason =~ /no approval rule/ })
    adopted = plan.select(&:approved?).last
    assert_equal(:quarantine, adopted.resolver)
    assert_equal(Dnsruby::RCode::NOERROR, adopted.response.rcode.code)
    assert_nil(adopted.error)
  end

  def test_explicitly_configured_fqdn_still_resolves
    dns = build_dns
    reply, reply_name = dns.send_query('db.corp.internal.')
    assert_equal(Dnsruby::RCode::NOERROR, reply.rcode.code)
    assert_equal(Dnsruby::Name.create('db.corp.internal.'), reply_name)
    assert_empty(@default.received)
    assert_equal([Dnsruby::Name.create('db.corp.internal.')], @quarantine.queried_names)
    decision = dns.last_query_plan[0]
    assert(decision.approved?)
    assert_equal(:quarantine, decision.resolver)
  end

  def test_no_approved_candidate_keeps_reasons
    dns = build_dns(quarantine: nil, rules: { 'quarantine.example' => :quarantine })
    error = assert_raises(Dnsruby::ResolvError) { dns.send_query('host.quarantine.example.') }
    assert_match(/not configured/, error.message)
    assert_empty(@default.received)
    decision = dns.last_query_plan[0]
    refute(decision.approved?)
    assert_equal(:quarantine, decision.resolver)
    assert_match(/quarantine/, decision.reason)
  end

  def test_plan_query_reports_routing_without_traffic
    dns = build_dns
    plan = dns.plan_query('app')
    assert_empty(@default.received)
    assert_empty(@quarantine.received)
    routed = plan.select(&:approved?).map { |decision| [decision.candidate, decision.resolver] }
    assert_includes(routed, [Dnsruby::Name.create('app.corp.internal'), :default])
    assert_includes(routed, [Dnsruby::Name.create('app.quarantine.example'), :quarantine])
    plan.reject(&:approved?).each { |decision| refute_nil(decision.reason) }
  end

  def test_no_rules_approves_everything_for_default_resolver
    dns = build_dns(rules: {})
    plan = dns.plan_query('anything')
    assert(plan.all? { |decision| decision.approved? && decision.resolver == :default })
  end
end
