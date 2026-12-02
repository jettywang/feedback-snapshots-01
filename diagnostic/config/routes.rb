# frozen_string_literal: true

# Host routes for the RequestStore deployment diagnostic. This file is loaded
# by Rails' own RoutesReloader during boot (paths["config/routes.rb"]), so the
# host error page and the two diagnostic endpoints are part of the real route
# set used by the constructed Rack stack.
#
# The controller constants are already required by the diagnostic runner before
# Rails boots.

Rails.application.routes.draw do
  get "/diag/ok",   to: Host::DiagController.action(:ok)
  get "/diag/fail", to: Host::DiagController.action(:fail)
  get "/500",       to: Host::ErrorsController.action(:internal_error)
end
