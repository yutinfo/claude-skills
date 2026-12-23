require "test_helper"

class SessionsControllerTest < ActionDispatch::IntegrationTest
  setup do
    @user = User.create!(email: "ada@example.com", password: "correct horse battery")
  end

  test "shows the sign in form" do
    get new_session_url

    assert_response :success
    assert_select "form[action=?]", session_path
  end

  test "signs in with valid credentials" do
    post session_url, params: { email: "Ada@Example.com ", password: "correct horse battery" }

    assert_redirected_to root_url
    assert_equal @user.id, session[:user_id]
  end

  test "rejects a wrong password" do
    post session_url, params: { email: "ada@example.com", password: "not the password" }

    assert_response :unprocessable_content
    assert_nil session[:user_id]
  end

  test "rejects an unknown email" do
    post session_url, params: { email: "nobody@example.com", password: "correct horse battery" }

    assert_response :unprocessable_content
    assert_nil session[:user_id]
  end

  test "signs out" do
    sign_in_as @user
    delete session_url

    assert_redirected_to new_session_url
    assert_nil session[:user_id]
  end
end
