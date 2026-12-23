class User < ApplicationRecord
  has_secure_password

  normalizes :email, with: ->(email) { email.strip.downcase }

  validates :email, presence: true,
                    uniqueness: true,
                    length: { maximum: 254 },
                    format: { with: URI::MailTo::EMAIL_REGEXP }
end
