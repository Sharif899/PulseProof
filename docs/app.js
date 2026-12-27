const demo={
 health:74.05,
 cards:[["Services","3"],["Events","300000"],["Metrics","180"],["Spans","5"],["Audit","Valid"]],
 slos:[
  {service:"checkout",availability:"99.9533%",burn:"0.47",budget:53.3,status:"healthy"},
  {service:"search",availability:"99.9867%",burn:"0.13",budget:86.7,status:"healthy"},
  {service:"payments",availability:"99.9867%",burn:"0.13",budget:86.7,status:"healthy"}
 ],
 alerts:[["pending","checkout latency crossed 800 ms"],["firing","checkout latency stayed high"],["resolved","search cpu returned below threshold"]],
 trace:[["checkout request","920 ms"],["payments charge","640 ms"],["payments write","210 ms"]],
 proof:["SLO and burn rate","Alert state machine","Trace critical path","Log redaction","Robust anomalies","Capacity forecast","SQLite audit chain","HTTP API and CLI"]
};
const el=id=>document.getElementById(id);
function render(){
 el("health").textContent=demo.health;
 el("cards").innerHTML=demo.cards.map(x=>`<article class="card"><strong>${x[1]}</strong><span>${x[0]}</span></article>`).join("");
 el("slos").innerHTML=demo.slos.map(x=>`<div class="slo"><div class="row"><strong>${x.service}</strong><span class="badge">${x.status}</span></div><div class="row"><span>Availability ${x.availability}</span><span>Burn ${x.burn}</span><span>Budget ${x.budget}%</span></div><div class="bar"><div class="fill" style="width:${x.budget}%"></div></div></div>`).join("");
 el("alerts").innerHTML=`<div class="timeline">${demo.alerts.map(x=>`<div><strong>${x[0]}</strong><br>${x[1]}</div>`).join("")}</div>`;
 el("trace").innerHTML=`<div class="timeline">${demo.trace.map(x=>`<div><strong>${x[0]}</strong><br>${x[1]}</div>`).join("")}</div>`;
 el("proof").innerHTML=demo.proof.map(x=>`<div><strong>${x}</strong></div>`).join("");
 draw();
 el("forecast").textContent="CPU trend rises about 1 point per day in the synthetic demo. Saturation is projected before capacity.";
}
function draw(){
 const c=el("chart"),ctx=c.getContext("2d");ctx.clearRect(0,0,c.width,c.height);
 ctx.strokeStyle="#d9e6ec";ctx.lineWidth=1;
 for(let i=0;i<6;i++){const y=30+i*45;ctx.beginPath();ctx.moveTo(45,y);ctx.lineTo(690,y);ctx.stroke();}
 ctx.strokeStyle="#e76f51";ctx.setLineDash([8,7]);ctx.beginPath();ctx.moveTo(45,55);ctx.lineTo(690,55);ctx.stroke();ctx.setLineDash([]);
 ctx.strokeStyle="#007f73";ctx.lineWidth=4;ctx.beginPath();
 for(let i=0;i<30;i++){const x=50+i*21,y=255-i*5.4-Math.sin(i/3)*8;i?ctx.lineTo(x,y):ctx.moveTo(x,y);}
 ctx.stroke();ctx.fillStyle="#073b4c";ctx.font="700 18px system-ui";ctx.fillText("Capacity",52,45);ctx.fillText("CPU trend",52,285);
}
function analyse(){
 const lines=el("logs").value.split("\n").filter(Boolean);
 const errors=lines.filter(x=>/ERROR|CRITICAL|FATAL/.test(x)).length;
 const redacted=el("logs").value.replace(/(token|password|secret|api_key)=\S+/gi,"$1=[REDACTED]");
 el("logout").textContent=`Lines ${lines.length}\nErrors ${errors}\nError rate ${(errors/Math.max(1,lines.length)*100).toFixed(1)}%\n\n${redacted}`;
}
el("refresh").addEventListener("click",render);
el("analyse").addEventListener("click",analyse);
render();analyse();
