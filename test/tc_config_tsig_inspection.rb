require_relative 'spec_helper'
require 'minitest/mock'
require 'tempfile'
require 'stringio'
require 'json'

class ConfigTsigInspectionTest < Minitest::Test
  KEY_NAME = 'ops-key.example.'
  FILE_SECRET_TEXT = 'file-source-test-material-2f4c7a'
  CONSTRUCTOR_SECRET_TEXT = 'constructor-source-test-material-9a1d3e'
  FILE_SECRET = [FILE_SECRET_TEXT].pack('m0')
  CONSTRUCTOR_SECRET = [CONSTRUCTOR_SECRET_TEXT].pack('m0')

  def with_config_file(contents)
    Tempfile.create('dnsruby-config-check') do |file|
      file.write(contents)
      file.flush
      yield file.path
    end
  end

  def with_memory_logger(level = Logger::DEBUG)
    output = StringIO.new
    logger = Logger.new(output)
    logger.level = level
    Dnsruby.stub(:log, logger) { yield output }
  end

  def assert_no_secret(output, *secrets)
    secrets.each do |secret|
      refute_includes(output, secret)
      refute_includes(output, [secret].pack('m0'))
    end
  end

  # The temp file is the selected real configuration. The validated TSIG
  # record must be kept on the resolver and its actual sender so a query can
  # be signed with the configured name and algorithm.
  def test_file_config_is_selected_and_its_signing_key_is_retained
    with_config_file(<<~CONF) do |path|
      nameserver 192.0.2.53
      search internal.example.test
      options ndots:2
    CONF
      with_memory_logger do |log_output|
        resolver = Dnsruby::Resolver.new(
          config_info: path,
          tsig: [KEY_NAME, FILE_SECRET, 'hmac-sha256'])
        begin
          assert_equal({kind: :file, path: path}, resolver.config.source)
          assert_equal(['192.0.2.53'], resolver.config.nameserver)
          assert_equal(['192.0.2.53'], resolver.single_resolvers.map(&:server))

          key = resolver.tsig
          assert_instance_of(Dnsruby::RR::TSIG, key)
          assert_equal(KEY_NAME.delete_suffix('.'), key.name.to_s)
          assert_equal('hmac-sha256', key.algorithm.to_s)
          assert_equal(FILE_SECRET, key.key)
          assert_same(key, resolver.single_resolvers.first.tsig)
          assert_no_secret(key.inspect, FILE_SECRET_TEXT)

          query = Dnsruby::Message.new('internal.example.test.')
          wire = resolver.single_resolvers.first.make_query_packet(query)
          decoded = Dnsruby::Message.decode(wire)
          refute_nil(decoded.tsig)
          assert_equal(KEY_NAME.delete_suffix("."), decoded.tsig.name.to_s)
          assert_equal('hmac-sha256', decoded.tsig.algorithm.to_s)
          server_key = Dnsruby::RR.create(name: KEY_NAME, type: 'TSIG', klass: 'ANY',
            key: FILE_SECRET, algorithm: 'hmac-sha256')
          reply = Dnsruby::Message.new('internal.example.test.')
          reply.header.qr = true
          server_key.apply(reply, decoded)
          reply_wire = reply.encode
          verified = Dnsruby::Message.decode(reply_wire)
          assert_equal(true, key.verify(decoded, verified, reply_wire))
          assert(verified.verified?)

          summary = Dnsruby::ConfigInspection.resolver(resolver)
          assert_equal(true, summary[:ok])
          assert_equal({kind: :file, path: path}, summary[:source])
          assert_equal(['192.0.2.53'], summary[:nameservers])
          assert_equal({
            present: true,
            usable: true,
            name: KEY_NAME,
            algorithm: 'hmac-sha256.',
            key_digest: summary[:tsig][:key_digest]
          }, summary[:tsig])
          assert_match(/\A[0-9a-f]{16}\z/, summary[:tsig][:key_digest])

          shareable = JSON.generate(summary)
          assert_no_secret(shareable, FILE_SECRET_TEXT)
          assert_no_secret(log_output.string, FILE_SECRET_TEXT)
          assert_includes(log_output.string, KEY_NAME.delete_suffix('.'))
          assert_includes(log_output.string, 'hmac-sha256')
        ensure
          resolver&.close
        end
      end
    end
  end

  # The same TSIG name is used from a file-backed source and a constructor
  # source, with different secrets. The shared JSON must distinguish the two
  # configurations by source and key digest, never by copying either secret.
  def test_same_key_name_from_two_sources_is_shareable_and_distinguishable
    with_config_file(<<~CONF) do |path|
      nameserver 192.0.2.53
      search internal.example.test
    CONF
      with_memory_logger do |log_output|
        file_resolver = Dnsruby::Resolver.new(
          config_info: path,
          tsig: [KEY_NAME, FILE_SECRET, 'hmac-sha256'])
        constructor_resolver = Dnsruby::Resolver.new(
          config_info: {nameserver: ['198.51.100.53'], search: ['constructor.example.test']},
          tsig: [KEY_NAME, CONSTRUCTOR_SECRET, 'hmac-sha1'])
        begin
          file_summary = Dnsruby::ConfigInspection.resolver(file_resolver)
          constructor_summary = Dnsruby::ConfigInspection.resolver(constructor_resolver)

          assert_equal({kind: :file, path: path}, file_summary[:source])
          assert_equal({kind: :hash, keys: ['nameserver', 'search']}, constructor_summary[:source])
          assert_equal(['192.0.2.53'], file_summary[:nameservers])
          assert_equal(['198.51.100.53'], constructor_summary[:nameservers])

          assert_equal(KEY_NAME, file_summary[:tsig][:name])
          assert_equal(KEY_NAME, constructor_summary[:tsig][:name])
          assert_equal('hmac-sha256.', file_summary[:tsig][:algorithm])
          assert_equal('hmac-sha1.', constructor_summary[:tsig][:algorithm])
          refute_equal(file_summary[:tsig][:key_digest], constructor_summary[:tsig][:key_digest])

          assert_equal(['192.0.2.53'], file_resolver.single_resolvers.map(&:server))
          assert_equal(['198.51.100.53'], constructor_resolver.single_resolvers.map(&:server))
          assert_equal(FILE_SECRET, file_resolver.tsig.key)
          assert_equal(CONSTRUCTOR_SECRET, constructor_resolver.tsig.key)

          %w[hmac-sha256 hmac-sha1].each do |algorithm|
            resolver = algorithm == 'hmac-sha256' ? file_resolver : constructor_resolver
            query = Dnsruby::Message.new('example.test.')
            wire = resolver.single_resolvers.first.make_query_packet(query)
            decoded = Dnsruby::Message.decode(wire)
            assert_equal(KEY_NAME.delete_suffix("."), decoded.tsig.name.to_s)
            assert_equal(algorithm, decoded.tsig.algorithm.to_s)
          end

          json = JSON.generate([file_summary, constructor_summary])
          assert_equal(2, JSON.parse(json).length)
          assert_no_secret(json, FILE_SECRET_TEXT, CONSTRUCTOR_SECRET_TEXT)
          assert_no_secret(log_output.string, FILE_SECRET_TEXT, CONSTRUCTOR_SECRET_TEXT)
        ensure
          file_resolver&.close
          constructor_resolver&.close
        end
      end
    end
  end

  # A missing explicit configuration is a read failure for the shared report,
  # while the ordinary setter contract still raises for local callers.
  def test_config_read_failure_is_reported_without_key_material
    contents = "nameserver 192.0.2.53\n"
    with_config_file(contents) do |path|
      config = Dnsruby::Config.new

      config.set_config_info(path)
      # Read from the real selected file, not from the default_config_hash stub.
      success = Dnsruby::ConfigInspection.config(config)
      assert_equal(true, success[:ok])
      assert_equal({kind: :file, path: path}, success[:source])
      assert_equal(['192.0.2.53'], config.nameserver)

      missing = File.join(File.dirname(path), 'missing-dnsruby-config.conf')
      assert_raises(Errno::ENOENT) { config.set_config_info(missing) }
      failure = Dnsruby::ConfigInspection.config(config)
      assert_equal(false, failure[:ok])
      assert_equal({kind: :file, path: missing}, failure[:source])
      # A failed replacement keeps the last usable nameservers for reporting.
      assert_equal(['192.0.2.53'], failure[:nameservers])
      assert_match(/Errno::ENOENT/, failure[:error])
      refute_includes(JSON.generate(failure), FILE_SECRET_TEXT)
      refute_includes(JSON.generate(failure), [FILE_SECRET_TEXT].pack('m0'))
    end
  end

  # This control configuration never sets a signing option. It must stay
  # unsigned and still produce a shareable success summary.
  def test_normal_config_without_signing_options_stays_unsigned
    with_config_file("nameserver 203.0.113.53\nsearch unsig.example.test\n") do |path|
      with_memory_logger do |log_output|
        resolver = Dnsruby::Resolver.new(config_info: path)
        begin
          assert_nil(resolver.tsig)
          assert_nil(resolver.single_resolvers.first.tsig)
          summary = Dnsruby::ConfigInspection.resolver(resolver)
          assert_equal(true, summary[:ok])
          assert_equal({kind: :file, path: path}, summary[:source])
          assert_equal(['203.0.113.53'], summary[:nameservers])
          assert_nil(summary[:tsig])

          query = Dnsruby::Message.new('unsig.example.test.')
          wire = resolver.single_resolvers.first.make_query_packet(query)
          assert_nil(Dnsruby::Message.decode(wire).tsig)
          refute_includes(log_output.string, 'TSIG signing now using')
          refute_includes(JSON.generate(summary), 'key_digest')
        ensure
          resolver&.close
        end
      end
    end
  end
end
