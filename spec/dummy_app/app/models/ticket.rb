# frozen_string_literal: true

# An STI base class whose table was migrated from a legacy set of class
# names. Historical versions still reference the legacy names; the
# application declares the mapping on its version class, `TicketVersion`.
class Ticket < ApplicationRecord
  has_paper_trail versions: { class_name: "TicketVersion" }

  # A type-cast column, to prove that reification of historically-mapped
  # classes still goes through the target model's normal attribute
  # deserialization.
  serialize :properties, coder: JSON
end
