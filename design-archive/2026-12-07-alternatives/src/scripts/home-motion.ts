const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');
const ease = 'cubic-bezier(.2,.75,.25,1)';
const reveals = document.querySelectorAll<HTMLElement>('[data-reveal]');
let revealObserver: IntersectionObserver | undefined;
if (!reducedMotion.matches && 'IntersectionObserver' in window) {
  revealObserver = new IntersectionObserver(entries => entries.forEach(entry => {
    if (entry.isIntersecting) { entry.target.classList.add('is-visible'); revealObserver?.unobserve(entry.target); }
  }), { threshold: .09, rootMargin:'0px 0px 25px 0px' });
  reveals.forEach(el => { el.classList.add('reveal-ready'); revealObserver?.observe(el); });
}
function showAllReveals() { reveals.forEach(el => el.classList.add('is-visible')); }
const flow = document.querySelector<HTMLElement>('[data-story-flow]');
const chapters = [...document.querySelectorAll<HTMLElement>('[data-story-chapter]')];
const shots = [...document.querySelectorAll<HTMLElement>('[data-story-shot]')];
let currentStory = 0;
function activateStory(index:number) {
  currentStory = index;
  chapters.forEach((chapter,i)=>chapter.classList.toggle('is-current',i===index));
  shots.forEach((shot,i)=>{
    shot.classList.toggle('is-active',i===index);
    if(reducedMotion.matches)shot.removeAttribute('aria-hidden');
    else shot.setAttribute('aria-hidden',String(i!==index));
  });
  const meter=flow?.querySelector<HTMLElement>('.story-meter > span');
  if(meter)meter.style.width=((index+1)/chapters.length*100)+'%';
}
document.querySelectorAll<HTMLButtonElement>('[data-story-pick]').forEach(button=>button.addEventListener('click',()=>{
  const index=Number(button.dataset.storyPick);
  activateStory(index);
  if(reducedMotion.matches)shots[index]?.scrollIntoView({block:'nearest',behavior:'instant'});
  else if(innerWidth<=820)flow?.querySelector('.story-sticky')?.scrollIntoView({block:'nearest',behavior:'smooth'});
}));
if(reducedMotion.matches) { flow?.classList.add('motion-reduced');shots.forEach(s=>s.removeAttribute('aria-hidden')); }
reducedMotion.addEventListener('change',()=>{
  flow?.classList.toggle('motion-reduced',reducedMotion.matches);
  if(reducedMotion.matches){revealObserver?.disconnect();showAllReveals();shots.forEach(s=>s.removeAttribute('aria-hidden'));cinematic?.style.removeProperty('--hero-progress');}
  else activateStory(currentStory);
});
const cinematic = document.querySelector<HTMLElement>('[data-cinematic]');
let scrollPending=false;
function updateScroll() {
  scrollPending=false;
  if(reducedMotion.matches)return;
  if(cinematic) {
    const rect=cinematic.getBoundingClientRect();
    const progress=Math.max(0,Math.min(1,-rect.top/Math.max(1,rect.height)));
    cinematic.style.setProperty('--hero-progress',String(progress));
  }
  if(flow && innerWidth>820) {
    let closest=0; let distance=Infinity;
    chapters.forEach((chapter,i)=>{const rect=chapter.getBoundingClientRect();const d=Math.abs(rect.top+rect.height/2-innerHeight*.53);if(d<distance){closest=i;distance=d;}});
    if(closest!==currentStory)activateStory(closest);
  }
}
function queueScroll(){if(!scrollPending){scrollPending=true;requestAnimationFrame(updateScroll);}}
if(cinematic||flow){addEventListener('scroll',queueScroll,{passive:true});addEventListener('resize',queueScroll);queueScroll();}
document.querySelectorAll<HTMLElement>('[data-workspace]').forEach(workspace=>{
  const controls=[...workspace.querySelectorAll<HTMLButtonElement>('[data-workspace-view]')];
  const panels=[...workspace.querySelectorAll<HTMLElement>('[data-workspace-panel]')];
  controls.forEach(button=>button.addEventListener('click',()=>{
    if(button.getAttribute('aria-pressed')==='true')return;
    controls.forEach(control=>control.setAttribute('aria-pressed',String(control===button)));
    panels.forEach(panel=>{
      panel.getAnimations().forEach(animation=>animation.cancel());
      panel.hidden=panel.dataset.workspacePanel!==button.dataset.workspaceView;
      if(!panel.hidden&&!reducedMotion.matches) panel.animate([{opacity:0,transform:'translateY(14px)'},{opacity:1,transform:'translateY(0)'}],{duration:420,easing:ease});
    });
  }));
});
const lightbox=document.querySelector<HTMLDialogElement>('#product-lightbox');
const lightboxImage=lightbox?.querySelector<HTMLImageElement>('img');
document.querySelectorAll<HTMLButtonElement>('[data-expand]').forEach(button=>button.addEventListener('click',()=>{
  const figure=button.closest('figure');
  const image=[...(figure?.querySelectorAll<HTMLImageElement>('img')??[])].find(img=>getComputedStyle(img).display!=='none'&&img.getClientRects().length>0);
  if(!lightbox||!lightboxImage||!image)return;
  lightboxImage.src=image.currentSrc||image.src;lightboxImage.alt=image.alt;
  lightbox.showModal();
  if(!reducedMotion.matches)lightbox.animate([{opacity:0,transform:'scale(.965)'},{opacity:1,transform:'scale(1)'}],{duration:320,easing:ease});
}));
lightbox?.querySelector('button')?.addEventListener('click',()=>lightbox.close());
lightbox?.addEventListener('click',event=>{if(event.target===lightbox){const r=lightbox.getBoundingClientRect();if(event.clientX<r.left||event.clientX>r.right||event.clientY<r.top||event.clientY>r.bottom)lightbox.close();}});

