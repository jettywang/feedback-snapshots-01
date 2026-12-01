# frozen_string_literal: true

# Versions of `Ticket` records, including historical versions written
# before the STI table was migrated off the legacy class names.
class TicketVersion < PaperTrail::Version
  self.table_name = "ticket_versions"

  self.historical_type_map = {
    "LegacyTicket" => "Ticket",
    "LegacyBillingTicket" => "BillingTicket",
    "LegacyOpsTicket" => "OpsTicket"
  }
end
