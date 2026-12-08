# no-op shim: lab image lacks the Rails/development gems from the Gemfile
module Bundler
  def self.require(*groups); end

  def self.setup(*); end
end unless defined?(Bundler)
