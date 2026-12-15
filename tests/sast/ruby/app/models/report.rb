class Report < ApplicationRecord
  def self.for_owner(owner)
    # ruleid: ruby-sql-injection
    where("owner = '#{owner}'")
  end

  def self.recent(days)
    # ok: ruby-sql-injection
    where("created_at > ?", days.days.ago)
  end

  def self.by_table(id)
    # ok: ruby-sql-injection
    where("#{quoted_table_name}.id = ?", id)
  end

  def self.with_status(status)
    # ruleid: ruby-sql-injection
    find_by_sql(<<~SQL)
      SELECT * FROM reports
      WHERE status = '#{status}'
    SQL
  end

  def self.limited(count)
    # ok: ruby-sql-injection
    find_by_sql("SELECT * FROM reports LIMIT #{count.to_i}")
  end

  def self.archive(title)
    # ruleid: ruby-sql-injection
    connection.execute("UPDATE reports SET archived = 1 WHERE title = " + title)
  end

  def self.ordered(column)
    # ruleid: ruby-sql-injection
    order(Arel.sql("#{column} DESC"))
  end

  STATUS_COLUMN = "status".freeze

  def self.pending
    # ok: ruby-sql-injection
    where("#{STATUS_COLUMN} = 'pending'")
  end
end
