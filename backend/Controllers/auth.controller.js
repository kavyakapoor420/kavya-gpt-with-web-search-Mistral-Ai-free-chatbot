import jwt from 'jsonwebtoken'

const getCookieOptions=(req)=>{
    // const isProduction=process.env.NODE_ENV==="production"
    const origin=req.get("origin" || "")
    const isCrossSite = /^https:\/\/.+\.vercel\.app$/.test(origin);


    return {
        httpOnly:true,
        sameSite:isCrossSite ? 'none' :true ,
        secure:isCrossSite,

        maxAge:7*24*60*60*1000 
    }
}

/**
 * @desc Register a new user 
 * @rouute POST /api/auth/register
 * @access Public 
 * @returns 
 * @body {username,password}
 */

export async function resgiter(req,res){

    const {username,password}=req.body ;

    const isUserAlreadyExists=await User.findOne({username})

    if(isUserAlreadyExists){
        return res.status(400).json({
            message:"user with this username already exists",
            success:false,
            err:"User already exists"
        })
    }

    const user=await User.create({username,password})

    const token=jwt.sign({
        id:user._id,
        username:user.username,

    },process.env.JWT_SECRET,{
        expiresIn:"7d"
    })

    res.cookie("token",token,getCookieOptions(req))

    res.status(201).json({
        message:"user registered successfully",
        success:true,
        user:{
            id:user._id,
            username:user.username
        }
    })
}