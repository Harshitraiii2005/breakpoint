resource "aws_s3_bucket_acl" "assets" {
  bucket = "assets"
  acl    = "public-read"
}
