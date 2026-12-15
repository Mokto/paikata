module ApplicationHelper
  def badge(user)
    # ruleid: ruby-unsafe-html-safe
    "<span class=\"badge\">#{user.display_name}</span>".html_safe
  end

  def escaped_badge(user)
    # ok: ruby-unsafe-html-safe
    "<span class=\"badge\">#{h(user.display_name)}</span>".html_safe
  end

  def note(text)
    # ruleid: ruby-unsafe-html-safe
    raw("<p>" + text + "</p>")
  end

  def icon_link(user)
    # ok: ruby-unsafe-html-safe
    "#{link_to(user.name, user_path(user))} <i class=\"icon\"></i>".html_safe
  end

  def tagged(user)
    # ok: ruby-unsafe-html-safe
    content_tag(:span, user.display_name, class: "badge")
  end

  def counter(items)
    # ok: ruby-unsafe-html-safe
    "<b>#{items.size}</b>".html_safe
  end

  def static
    # ok: ruby-unsafe-html-safe
    "<br>".html_safe
  end
end
