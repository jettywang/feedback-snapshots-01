# --
# Copyright 2007 Nominet UK
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
# ++
require 'digest/sha2'

module Dnsruby
  # Builds a diagnostic view of a resolver configuration for an operations
  # platform. The view identifies the selected configuration source, the
  # configured nameservers and the TSIG key name and algorithm. It never
  # copies a TSIG secret: the key is identified by a short digest instead.
  #
  #   Dnsruby::ConfigInspection.resolver(resolver)
  #   Dnsruby::ConfigInspection.config(config)
  #
  # The result contains only Hash, Array, String, Integer, Symbol, true, false
  # and nil values, so it can be serialized for a shared report. A failed
  # configuration read is represented by <tt>ok: false</tt> and an error
  # classification rather than by raising.
  module ConfigInspection
    REDACTED = '[REDACTED]'.freeze
    DIGEST_LENGTH = 16

    class << self
      # Summarize a Resolver, SingleResolver or PacketSender.
      def resolver(resolver)
        key = resolver.respond_to?(:tsig) ? resolver.tsig : nil
        resolver.config.summary.merge(tsig: tsig_summary(key))
      end

      # Summarize a Config directly.
      def config(config)
        config.summary
      end

      # A diagnostic for one TSIG key record. The secret is represented by a
      # digest so two configurations using the same key name but different
      # secrets remain distinguishable without exposing either secret.
      def tsig_summary(key)
        return nil unless key
        unless key.respond_to?(:key) && key.respond_to?(:name) && key.respond_to?(:algorithm)
          return {present: true, usable: false}
        end
        {
          present: true,
          usable: !key.key.nil?,
          name: absolute_name(key.name),
          algorithm: absolute_name(key.algorithm),
          key_digest: key_digest(key.key)
        }
      end

      private

      def absolute_name(name)
        text = name.to_s.dup
        text.end_with?('.') ? text : text + '.'
      end

      def key_digest(secret)
        return nil if secret.nil?
        decoded = begin
          secret.to_s.unpack1('m*')
        rescue ArgumentError
          nil
        end
        material = decoded && !decoded.empty? ? decoded : secret.to_s
        Digest::SHA256.hexdigest(material)[0, DIGEST_LENGTH]
      end
    end
  end
end
