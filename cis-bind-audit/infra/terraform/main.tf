terraform {
  required_version = ">= 1.6, < 2.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0, < 7.0"
    }
  }
}

provider "aws" {
  region = var.region
  default_tags {
    tags = { Project = var.project, ManagedBy = "terraform" }
  }
}

variable "region" {
  type    = string
  default = "us-east-1"
}
variable "project" {
  type    = string
  default = "group6-ci"
}
variable "zone" {
  type    = string
  default = "group6.local"
}
variable "admin_cidr" {
  type        = string
  description = "IP quản trị hoặc runner CI /32 được phép SSH"
  validation {
    condition     = can(cidrhost(var.admin_cidr, 0)) && endswith(var.admin_cidr, "/32")
    error_message = "admin_cidr phải là địa chỉ IPv4 /32."
  }
}
variable "key_name" {
  type        = string
  description = "Tên key pair đã tồn tại, hoặc tên key pair tạm nếu public_key được cung cấp"
}
variable "public_key" {
  type        = string
  default     = ""
  description = "Public SSH key cho CI; private key luôn nằm ngoài Terraform state"
}
variable "instance_type" {
  type    = string
  default = "t3.small"
}
variable "ami_owner" {
  type    = string
  default = "792107900819"
}
variable "build_work" {
  type        = string
  description = "WORK tuyệt đối đã được group6-topology.sh render sinh userdata"
}

data "aws_ami" "rocky" {
  most_recent = true
  owners      = [var.ami_owner]
  filter {
    name   = "name"
    values = ["Rocky-9-EC2-Base-9*x86_64*"]
  }
  filter {
    name   = "architecture"
    values = ["x86_64"]
  }
  filter {
    name   = "state"
    values = ["available"]
  }
}

resource "aws_key_pair" "ci" {
  count      = var.public_key == "" ? 0 : 1
  key_name   = var.key_name
  public_key = var.public_key
}

locals {
  networks = { dns = "10.0.10.0/24", cli = "10.0.20.0/24", atk = "10.0.30.0/24" }
  hosts = {
    ns1      = { subnet = "dns", ip = "10.0.10.11", sg = "dns" }
    ns2      = { subnet = "dns", ip = "10.0.10.12", sg = "dns" }
    client   = { subnet = "cli", ip = "10.0.20.11", sg = "client" }
    attacker = { subnet = "atk", ip = "10.0.30.11", sg = "attacker" }
  }
  dns_sources = {
    "tcp-dns" = { protocol = "tcp", cidr = "10.0.10.0/24" }
    "udp-dns" = { protocol = "udp", cidr = "10.0.10.0/24" }
    "tcp-cli" = { protocol = "tcp", cidr = "10.0.20.0/24" }
    "udp-cli" = { protocol = "udp", cidr = "10.0.20.0/24" }
    "tcp-atk" = { protocol = "tcp", cidr = "10.0.30.0/24" }
    "udp-atk" = { protocol = "udp", cidr = "10.0.30.0/24" }
  }
}

resource "aws_vpc" "lab" {
  cidr_block = "10.0.0.0/16"
  tags       = { Name = var.project }
}
resource "aws_subnet" "lab" {
  for_each          = local.networks
  vpc_id            = aws_vpc.lab.id
  cidr_block        = each.value
  availability_zone = "${var.region}a"
  tags              = { Name = "${var.project}-${each.key}" }
}
resource "aws_internet_gateway" "lab" {
  vpc_id = aws_vpc.lab.id
}
resource "aws_route_table" "lab" {
  vpc_id = aws_vpc.lab.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.lab.id
  }
}
resource "aws_route_table_association" "lab" {
  for_each       = aws_subnet.lab
  subnet_id      = each.value.id
  route_table_id = aws_route_table.lab.id
}
resource "aws_security_group" "lab" {
  for_each    = toset(["dns", "client", "attacker"])
  name        = "${var.project}-${each.key}"
  description = "CIS BIND lab ${each.key}"
  vpc_id      = aws_vpc.lab.id
}
resource "aws_vpc_security_group_ingress_rule" "ssh" {
  for_each          = aws_security_group.lab
  security_group_id = each.value.id
  cidr_ipv4         = var.admin_cidr
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
}
resource "aws_vpc_security_group_ingress_rule" "icmp" {
  for_each          = aws_security_group.lab
  security_group_id = each.value.id
  cidr_ipv4         = "10.0.0.0/16"
  ip_protocol       = "icmp"
  from_port         = -1
  to_port           = -1
}
resource "aws_vpc_security_group_egress_rule" "outbound" {
  for_each          = aws_security_group.lab
  security_group_id = each.value.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
}
resource "aws_vpc_security_group_ingress_rule" "dns" {
  for_each          = local.dns_sources
  security_group_id = aws_security_group.lab["dns"].id
  cidr_ipv4         = each.value.cidr
  ip_protocol       = each.value.protocol
  from_port         = 53
  to_port           = 53
}
resource "aws_instance" "lab" {
  for_each                    = local.hosts
  ami                         = data.aws_ami.rocky.id
  instance_type               = var.instance_type
  key_name                    = var.public_key == "" ? var.key_name : aws_key_pair.ci[0].key_name
  subnet_id                   = aws_subnet.lab[each.value.subnet].id
  private_ip                  = each.value.ip
  associate_public_ip_address = true
  vpc_security_group_ids      = [aws_security_group.lab[each.value.sg].id]
  user_data                   = file("${var.build_work}/userdata/${each.key}.sh")
  metadata_options {
    http_tokens   = "required"
    http_endpoint = "enabled"
  }
  root_block_device {
    volume_size           = 10
    volume_type           = "gp3"
    encrypted             = true
    delete_on_termination = true
  }
  tags       = { Name = "${var.project}-${each.key}" }
  depends_on = [aws_route_table_association.lab, aws_vpc_security_group_egress_rule.outbound]
}

output "lab_state" {
  value = {
    ENGINE        = "terraform"
    PROJECT       = var.project
    ZONE          = var.zone
    AWS_REGION    = var.region
    AZ            = "${var.region}a"
    INSTANCE_TYPE = var.instance_type
    ADMIN_CIDR    = var.admin_cidr
    KEY_NAME      = var.key_name
    VPC           = aws_vpc.lab.id
    NS1_ID        = aws_instance.lab["ns1"].id
    NS2_ID        = aws_instance.lab["ns2"].id
    CLI_ID        = aws_instance.lab["client"].id
    ATK_ID        = aws_instance.lab["attacker"].id
    NS1_PUB       = aws_instance.lab["ns1"].public_ip
    NS2_PUB       = aws_instance.lab["ns2"].public_ip
    CLI_PUB       = aws_instance.lab["client"].public_ip
    ATK_PUB       = aws_instance.lab["attacker"].public_ip
  }
}
