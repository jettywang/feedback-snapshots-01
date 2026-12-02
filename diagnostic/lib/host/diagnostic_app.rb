# frozen_string_literal: true

require "rails"


module Host
  # The host Rails application exercised by every scenario. It is a genuine
  # Rails::Application built and served through the real ActionDispatch
  # middleware stack; the three schemes only vary the RequestStore registration
  # policy applied by Diag::Runner.
  class DiagnosticApp < Rails::Application
  end
end
