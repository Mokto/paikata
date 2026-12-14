resource "random_pet" "name" {
  length = 3
}

resource "aws_s3_bucket" "logs" {
  bucket = random_pet.name.id
}
