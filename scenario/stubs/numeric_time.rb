class Numeric
  def minutes; self * 60; end
  alias minute minutes
  def hours; self * 3600; end
  alias hour hours
  def days; self * 86_400; end
  alias day days
end
