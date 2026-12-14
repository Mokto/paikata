resource "github_repository" "example" {
  visibility = "public"
  vulnerability_alerts = false
}
resource "github_branch_protection" "example" {
  require_signed_commits = false
}
resource "github_actions_environment_secret" "example" {
  plaintext_value = "sample"
}
