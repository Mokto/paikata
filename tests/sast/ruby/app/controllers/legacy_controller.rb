class LegacyController < ApplicationController
  ALLOWED_COLUMNS = %w[name email].freeze

  def index
    # ruleid: ruby-sql-injection
    @users = User.find(:all, :conditions => "age > #{params[:age]}")
    # ruleid: ruby-sql-injection
    @users = User.all(:order => params[:order], :limit => 10)
    # ok: ruby-sql-injection
    @users = User.find(:all, :conditions => { :age => params[:age] })
    # ok: ruby-sql-injection
    @users = User.find(:all, :conditions => ["age > ?", params[:age]])
    # ruleid: ruby-sql-injection
    @names = User.select(:id, params[:column])
    # ok: ruby-sql-injection
    @users = User.where("name" => params[:name])
    # ok: ruby-sql-injection
    @users = User.where(column => params[:value])
    # ruleid: ruby-sql-injection
    @users = User.where(params[:column] => params[:value])
    # ok: ruby-sql-injection
    @found = User.exists?(params[:id].to_s)
    # ok: ruby-sql-injection
    @users = User.where("age > #{sanitize(params[:age])}")
    # ok: ruby-sql-injection
    @users = User.where(User.arel_table[:id].eq(params[:id]))
    # ok: ruby-sql-injection
    @users = User.find_by(params.permit(:email))
    # ruleid: ruby-sql-injection
    @total = User.where("name = '#{params[:name]}'").count
  end

  def column_total(column)
    return unless ALLOWED_COLUMNS.include?(column)

    # ok: ruby-sql-injection
    User.where("#{column} IS NOT NULL").count
  end

  def scoped(column)
    # ruleid: ruby-sql-injection
    User.select("#{column}")
  end

  def show
    # ok: ruby-path-traversal
    render params[:action]
    # ok: ruby-path-traversal
    send_file Tempfile.new([params[:name], ".txt"])
    # ok: ruby-path-traversal
    CSV.foreach(params[:upload].tempfile) { |row| row }
    # ok: ruby-path-traversal
    File.read(params[:upload].path)
    # ruleid: ruby-path-traversal
    File.read(params[:upload].original_filename)
    # ruleid: ruby-code-injection
    load params[:plugin]
    # ruleid: ruby-regex-injection
    @matches = User.pluck(:name).grep(/#{params[:q]}/)
  end

  def follow
    # ok: ruby-open-redirect
    redirect_to User.find_by(name: params[:name])
    # ok: ruby-open-redirect
    redirect_to params.merge(host: "app.example.com")
    # ok: ruby-open-redirect
    redirect_to params.permit(:page, :sort)
    # ruleid: ruby-open-redirect
    redirect_to params.permit(:page, :host)
  end

  def import
    # ruleid: ruby-unsafe-deserialization
    rows = CSV.load(params[:rows])
    # ok: ruby-unsafe-deserialization
    rows = CSV.parse(params[:rows])
  end

  def update
    # ok: rails-mass-assignment
    @user.update(params.slice(:name).permit!)
  end
end
