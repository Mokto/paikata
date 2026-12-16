class UsersController < ApplicationController
  ALLOWED_SORTS = %w[name created_at].freeze
  REPORTS = %w[daily weekly].freeze

  def index
    name = params[:name]
    # ruleid: ruby-sql-injection
    @users = User.where("name = '#{name}'")
    # ok: ruby-sql-injection
    @users = User.where("name = ?", name)
    # ok: ruby-sql-injection
    @users = User.where(name: name, active: true)
    # ok: ruby-sql-injection
    @users = User.where(["name = ?", params[:name]])
    # ruleid: ruby-sql-injection
    @users = User.where(["name = '#{params[:name]}'"])
    # ruleid: ruby-sql-injection
    @users = User.order(params[:sort])
    # ok: ruby-sql-injection
    @users = User.order(params[:sort]) if ALLOWED_SORTS.include?(params[:sort])
    # ok: ruby-sql-injection
    @users = User.where("id = #{params[:id].to_i}")
    # ruleid: ruby-sql-injection
    @users = User.joins(:posts).where.not("posts.title LIKE '%" + params[:q] + "%'")
    # ruleid: ruby-sql-injection
    @count = User.count_by_sql("SELECT COUNT(*) FROM users WHERE role = '#{params[:role]}'")
    # ruleid: ruby-sql-injection
    @users = User.find_by_sql(format("SELECT * FROM users WHERE email = '%s'", params[:email]))
    # ruleid: ruby-sql-injection
    @total = User.pluck(params[:column])
    # ok: ruby-sql-injection
    @user = User.find(params[:id])
    # ok: ruby-sql-injection
    @user = User.find_by(email: params[:email])
  end

  def search
    sql = "SELECT id FROM users WHERE 1 = 1"
    sql << " AND city = '#{params[:city]}'"
    # ruleid: ruby-sql-injection
    ActiveRecord::Base.connection.execute(sql)
    conn = ActiveRecord::Base.connection
    # ruleid: ruby-sql-injection
    conn.select_all("SELECT * FROM users WHERE zip = #{params[:zip]}")
    # ok: ruby-sql-injection
    conn.select_all(ActiveRecord::Base.sanitize_sql_array(["SELECT * FROM users WHERE zip = ?", params[:zip]]))
  end

  def export
    file = params[:file]
    # ruleid: ruby-command-injection
    `tar czf /tmp/export.tgz #{file}`
    # ruleid: ruby-command-injection
    %x(gzip #{params[:path]})
    # ruleid: ruby-command-injection
    system("convert #{file} out.png")
    # ok: ruby-command-injection
    system("convert", file, "out.png")
    # ok: ruby-command-injection
    system("convert #{Shellwords.escape(file)} out.png")
    # ruleid: ruby-command-injection
    stdout, status = Open3.capture2("grep -r #{params[:q]} /srv/docs")
    # ok: ruby-command-injection
    stdout, status = Open3.capture2("grep", "-r", params[:q], "/srv/docs")
    # ruleid: ruby-command-injection
    IO.popen("lpr #{params[:printer]}") { |io| io.read }
    # ruleid: ruby-command-injection
    data = open(params[:source]).read
    # ok: ruby-command-injection
    `uptime`
  end

  def calculate
    # ruleid: ruby-code-injection
    result = eval(params[:expression])
    # ruleid: ruby-code-injection
    Report.class_eval("def #{params[:name]}; end")
    # ok: ruby-code-injection
    Report.class_eval { attr_reader :name }
    render json: result
  end

  def dispatch_action
    # ruleid: ruby-unsafe-reflection
    model = params[:type].constantize
    # ruleid: ruby-unsafe-reflection
    @user.send(params[:method])
    # ruleid: ruby-unsafe-reflection
    klass = Object.const_get(params[:class_name])
    # ok: ruby-unsafe-reflection
    @report = Report.public_send(params[:kind]) if REPORTS.include?(params[:kind])
    # ok: ruby-unsafe-reflection
    @user.send(:touch)
  end

  def download
    # ruleid: ruby-path-traversal
    send_file Rails.root.join("uploads", params[:filename])
    # ok: ruby-path-traversal
    send_file Rails.root.join("uploads", File.basename(params[:filename]))
    # ruleid: ruby-path-traversal
    contents = File.read("/srv/reports/#{params[:report]}")
    # ruleid: ruby-path-traversal
    FileUtils.rm_rf(File.join("/tmp/cache", params[:dir]))
    # ruleid: ruby-path-traversal
    render params[:page]
    # ruleid: ruby-path-traversal
    render template: "pages/#{params[:slug]}"
    # ok: ruby-path-traversal
    render :show
    # ok: ruby-path-traversal
    render json: { name: params[:name] }
  end

  def return_to
    # ruleid: ruby-open-redirect
    redirect_to params[:return_to]
    # ruleid: ruby-open-redirect
    redirect_to request.referer
    # ok: ruby-open-redirect
    redirect_to "/users/#{params[:id]}"
    # ok: ruby-open-redirect
    redirect_to params[:return_to], allow_other_host: false
    # ok: ruby-open-redirect
    redirect_to url_from(params[:return_to]) || root_path
    # ok: ruby-open-redirect
    redirect_to user_path(params[:id])
    # ruleid: ruby-open-redirect
    redirect_back fallback_location: params[:fallback]
  end

  def greet
    name = params[:name]
    # ruleid: ruby-reflected-xss, ruby-unsafe-html-safe
    @greeting = "<h1>Hello #{name}</h1>".html_safe
    # ruleid: ruby-reflected-xss
    @bio = raw(params[:bio])
    # ok: ruby-reflected-xss
    @bio = raw(sanitize(params[:bio]))
    # ok: ruby-reflected-xss
    @greeting = "<h1>Hello #{ERB::Util.html_escape(name)}</h1>".html_safe
    # ruleid: ruby-reflected-xss
    @link = helpers.link_to("Website", params[:website])
    # ok: ruby-reflected-xss
    @link = helpers.link_to("Profile", "/users/#{params[:id]}")
    # ok: ruby-reflected-xss
    render plain: params[:name]
  end

  def preview
    # ruleid: ruby-template-injection
    render inline: params[:template]
    # ok: ruby-template-injection
    render inline: "<p><%= name %></p>", locals: { name: params[:name] }
  end

  def card
    # ruleid: ruby-template-injection
    html = ERB.new(params[:layout]).result(binding)
    render html: html
  end

  def restore
    # ruleid: ruby-unsafe-deserialization
    state = Marshal.load(Base64.decode64(cookies[:state]))
    # ruleid: ruby-unsafe-deserialization
    settings = YAML.load(params[:settings])
    # ok: ruby-unsafe-deserialization
    settings = YAML.safe_load(params[:settings])
    # ok: ruby-unsafe-deserialization
    data = JSON.parse(request.raw_post)
    # ruleid: ruby-unsafe-deserialization
    data = Oj.load(request.body.read)
    # ok: ruby-unsafe-deserialization
    data = Oj.load(request.body.read, mode: :strict)
    # ok: ruby-unsafe-deserialization
    state = Marshal.load(cookies.encrypted[:state])
  end

  def filter
    # ruleid: ruby-regex-injection
    pattern = Regexp.new(params[:pattern])
    # ok: ruby-regex-injection
    pattern = Regexp.new(Regexp.escape(params[:pattern]))
    # ok: ruby-regex-injection
    pattern = Regexp.new("^[a-z]+$")
  end

  def create
    # ruleid: rails-mass-assignment
    @user = User.new(params.require(:user).permit!)
    # ok: rails-mass-assignment
    @user = User.new(params.require(:user).permit(:name, :email))
    # ruleid: rails-mass-assignment
    @user.update(params.to_unsafe_h)
    @user.save
  end

  def sorted
    sort = params[:sort]
    if ALLOWED_SORTS.include?(sort)
      # ok: ruby-sql-injection
      @users = User.order(sort)
    else
      # ruleid: ruby-sql-injection
      @users = User.order(sort)
    end
    logger.warn("unknown sort") unless ALLOWED_SORTS.include?(sort)
    # ruleid: ruby-sql-injection
    @users = User.order(sort)
    return head(:bad_request) unless ALLOWED_SORTS.include?(sort)
    # ok: ruby-sql-injection
    @users = User.order(sort)
  end
end
