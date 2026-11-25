"""Create standalone figures from verified native-hash counts and complete original-record transactions."""

import argparse
import json
from pathlib import Path

import matplotlib
matplotlib.use('Agg')
from matplotlib import pyplot as plt


def save(fig,folder,name):
    for ext in ('pdf','png'):
        fig.savefig(folder/(name+'.'+ext),dpi=170,bbox_inches='tight',pad_inches=.06)
    plt.close(fig)


def plot(folder):
    d = json.loads((folder/'frontier.json').read_bytes())
    plt.rcParams.update({'font.size':9,'axes.spines.top':False,'axes.spines.right':False,'pdf.fonttype':42})
    fig,(a,b) = plt.subplots(1,2,figsize=(9,3.25))
    for mode,color,mark in (('frequency','#006c9d','o'),('fixed','#aa591c','s')):
        for family,style,short in (('spaced','-','spaced'),('contiguous','--','contiguous')):
            rs = [r for r in d['synthetic']['fixtures'] if r['family'] == family]
            a.plot([r['log_keys'] for r in rs],[r['native'][mode]['bank_hash_joins']/r['incidences'] for r in rs],
                   color=color,ls=style,marker=mark,ms=3,label=mode.capitalize()+', '+short)
    a.set_xlabel('Number of registered keys')
    a.set_xticks([4,8,12,16],[r'$2^4$',r'$2^8$',r'$2^{12}$',r'$2^{16}$'])
    a.set_ylabel('Packed-array joins per changed key')
    a.set_title('Repeated updates to the same keys')
    a.legend(frameon=False,fontsize=8)
    panels = [('go49152','actual_update','Go · changed'),('go49152','uniform_rare','Go · rare'),
              ('go49152','mixed_absences','Go · mixed'),('sabre','actual_update','Sabre · changed'),
              ('sabre','uniform_rare','Sabre · rare'),('sabre','mixed_absences','Sabre · mixed')]
    for j,(m,col,mark,title) in enumerate((('frequency','#006c9d','o','Frequency banks'),('ordered','#aa591c','s','Ordered AVL'))):
        x = []
        for c,k,_ in panels:
            r = d['cases'][c]['multi'][k]['held_complete_bytes']
            x.append(r[m]/r['vindex'])
        b.scatter(x,[i+.13*(2*j-1) for i in range(len(x))],c=col,marker=mark,label=title,s=28)
    b.set_yticks(range(len(panels)),[v[2] for v in panels])
    b.invert_yaxis()
    b.axvline(1,ls='--',color='#555555',lw=.9)
    b.set_title('Batched authenticated windows')
    b.set_xlabel('Complete bytes / stock VIndex multiproof bytes')
    b.legend(frameon=False,loc='upper center',bbox_to_anchor=(.5,-.22),ncol=2,fontsize=8)
    for ax in (a,b):
        ax.grid(axis='y',lw=.6,color='#dddddd')
    fig.subplots_adjust(wspace=.45,bottom=.3,top=.87)
    save(fig,folder,'batch-information-frontier')

    fig,(a,b) = plt.subplots(1,2,figsize=(8.2,3.15))
    code = d['original_merkle_belts']['go']
    for ax,old,new,capt,limit in ((a,code['forward_peak'][0][0],code['forward_peak'][-1][0],'Forward bagging',19),
                                  (b,max(map(int,code['double_before']['histogram'])),max(map(int,code['double_after']['histogram'])),
                                   'Double bagging',6)):
        ax.barh([0,1],[old,new],color=['#5f6873','#007956'],height=.52,zorder=2)
        for i,v in enumerate((old,new)):
            ax.text(v+.13,i,str(v),va='center',fontweight='bold')
        ax.set_yticks([0,1],['Original','Scheduled'])
        ax.invert_yaxis()
        ax.set_xlim(0,limit+.8)
        ax.set_title(capt)
        ax.set_xlabel('Maximum new internal hashes per append')
        ax.grid(axis='x',lw=.6,color='#dddddd',zorder=0)
    fig.subplots_adjust(wspace=.35,bottom=.2)
    save(fig,folder,'same-root-hash-work')


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('folder',type=Path)
    plot(cli.parse_args().folder)
