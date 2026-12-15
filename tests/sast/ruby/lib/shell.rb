require "shellwords"
require "open3"

class Shell
  REVISION = "HEAD"

  def thumbnail(path, out)
    # ruleid: ruby-command-injection
    system("convert #{path} -resize 64x64 #{out}")
    # ok: ruby-command-injection
    system("convert", path, "-resize", "64x64", out)
    # ok: ruby-command-injection
    system("convert #{Shellwords.escape(path)} out.png")
    # ok: ruby-command-injection
    system("convert #{path.shellescape} out.png")
    safe = Shellwords.escape(out)
    # ok: ruby-command-injection
    system("cp #{safe} backup.png")
  end

  def cleanup(dir)
    # ruleid: ruby-command-injection
    `rm -rf #{dir}`
    # ruleid: ruby-command-injection
    %x(du -sh #{dir})
    command = "tar czf backup.tgz " + dir
    # ruleid: ruby-command-injection
    Open3.capture2(command)
    # ok: ruby-command-injection
    Open3.capture2("tar", "czf", "backup.tgz", dir)
  end

  def revision(count)
    # ok: ruby-command-injection
    `git rev-parse #{REVISION}`
    # ok: ruby-command-injection
    `git log -n #{count.to_i}`
    # ok: ruby-command-injection
    system("git status")
    # ok: ruby-command-injection
    `ps -o rss= -p #{Process.pid}`
    # ok: ruby-command-injection
    exec "RAILS_ENV=production ruby #{__FILE__}"
  end
end
