"use strict";
const by=id=>document.getElementById(id);
const fold=s=>s.normalize("NFD").toLowerCase().replace(/\p{M}/gu,"").replace(/đ/g,"d");
by("run").addEventListener("click",async()=>{
  const text=by("text").value,query=by("query").value;
  const bytes=new TextEncoder().encode(text);
  try{
    const digest=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",bytes)),b=>b.toString(16).padStart(2,"0")).join("");
    by("output").textContent="utf8_bytes: "+bytes.length+"\nsha256: "+digest+"\nnormalized: "+fold(text)+"\nmatch: "+(query.trim()!==""&&fold(text).includes(fold(query)))+"\nmode: local demonstration only";
  }catch(e){by("output").textContent="SHA-256 requires a secure browser context.";}
});