import Fastify from "fastify";
import fastifyStatic from "@fastify/static";
import path from "node:path";
import { fileURLToPath } from "node:url";
import crypto from "node:crypto";

const app = Fastify({ logger: true, trustProxy: true });
const dir = path.dirname(fileURLToPath(import.meta.url));
const port = Number(process.env.PORT || 3000);
const password = process.env.ACCESS_PASSWORD;
if (!password) {
  app.log.error("ACCESS_PASSWORD environment variable is required");
  process.exit(1);
}
const sessions = new Map();
const cookie = "rahbaz_session";
const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
const parseCookies = (s = "") => Object.fromEntries(s.split(";").map(x=>x.trim()).filter(Boolean).map(x=>{const i=x.indexOf("=");return [x.slice(0,i),decodeURIComponent(x.slice(i+1))]}));
const equal = (a,b) => { const x=Buffer.from(String(a)), y=Buffer.from(String(b)); return x.length===y.length && crypto.timingSafeEqual(x,y); };

app.get("/healthz", async () => ({status:"ok"}));
app.post("/api/login", async (req, reply) => {
  if (!equal(req.body?.password || "", password)) return reply.code(401).send({error:"رمز ورود اشتباه است"});
  const token=crypto.randomBytes(32).toString("hex");
  sessions.set(token, Date.now()+7*24*60*60*1000);
  reply.header("Set-Cookie",`${cookie}=${token}; HttpOnly${secure}; SameSite=Lax; Path=/; Max-Age=604800`);
  return {ok:true};
});
app.get("/api/session", async req => {
  const token=parseCookies(req.headers.cookie)[cookie], exp=token&&sessions.get(token);
  if(!exp || exp<Date.now()){if(token)sessions.delete(token);return {authenticated:false};}
  return {authenticated:true};
});
app.post("/api/logout", async (req,reply) => {
  const token=parseCookies(req.headers.cookie)[cookie]; if(token)sessions.delete(token);
  reply.header("Set-Cookie",`${cookie}=; HttpOnly${secure}; SameSite=Lax; Path=/; Max-Age=0`);
  return {ok:true};
});
await app.register(fastifyStatic,{root:path.join(dir,"public"),prefix:"/"});
app.setNotFoundHandler((_req,reply)=>reply.sendFile("index.html"));
await app.listen({port,host:"0.0.0.0"});
