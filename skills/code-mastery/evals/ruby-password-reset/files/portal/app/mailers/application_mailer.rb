class ApplicationMailer < ActionMailer::Base
  default from: ENV.fetch("MAIL_FROM", "Portal <no-reply@portal.example>")
  layout "mailer"
end
