resource "aws_security_group" "open" {
  name        = "planted-open"
  description = "Planted fixture"

  ingress {
    description = "all tcp from anywhere"
    from_port   = 0
    to_port     = 65535
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
