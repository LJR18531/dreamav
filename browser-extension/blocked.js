const params = new URLSearchParams(location.search);
const domain = params.get("domain");
const target = document.querySelector("#blocked-target");
if (domain && target) {
  target.textContent = `匹配域名：${domain}`;
}
