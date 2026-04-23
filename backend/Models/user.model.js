import mongoose from 'mongoose'
import bcrypt from 'bcrypt'

const userSchema=new mongoose.Schema({

    username:{
        type:String,
        required:true,
        unique:true,
    },
    password:{
        type:String,
        required:true,
        minLenght:6,
    },
},{timestamps:true})


userSchema.pre('save',async function(){
    if(!this.isModified("password")) return ;
    // const salt = await bcrypt.genSalt(saltRounds);
    // const hash = await bcrypt.hash(myPlaintextPassword, salt);
    this.password=await bcrypt.hash(this.password)

})

userSchema.methods.comparePassword=async function(candidtaePassword){
    return bcrypt.compare(candidtaePassword,this.password)
}

const User=mongoose.model("User",userSchema);


export default User;
