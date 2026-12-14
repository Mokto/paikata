resource "github_repository" "example" {
  visibility = "private"
  vulnerability_alerts = true
}
resource "github_branch_protection" "example" {
  require_signed_commits = true
}
resource "github_actions_environment_secret" "example" {
  encrypted_value = "sample"
}
